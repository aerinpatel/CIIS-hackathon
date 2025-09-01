from fastapi import FastAPI, UploadFile, File, HTTPException, BackgroundTasks, Request
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.middleware.cors import CORSMiddleware
import uuid, os
from worker.shared.local_db import SessionLocal, Job, Base, engine, cleanup_old_jobs
from worker.shared.local_storage import local_storage
from worker.shared.cleanup_service import start_cleanup_service, get_cleanup_stats
from apk_analyzer.config import load_config, load_default_config
from apk_analyzer.analyzers.static_analyzer import ApkAnalyzer
from worker.shared.integrations import vt_lookup_hash, vt_adjust_risk, gemini_insights, build_gemini_prompt, integrations_status, parse_llm_json
import json
from model.model import predict
from datetime import datetime

Base.metadata.create_all(bind=engine)

# Configure FastAPI with performance optimizations
app = FastAPI(
    title="APK Analyzer", 
    description="Static analysis service for detecting fake APKs",
    # Increase request size limit for large APK files (up to 500MB)
    max_request_size=500 * 1024 * 1024,
    # Enable request timeout handling
    timeout=300
)

# Add middleware for performance
app.add_middleware(
    GZipMiddleware, 
    minimum_size=1000,  # Compress responses > 1KB
    compresslevel=6     # Balanced compression speed/size
)

# Add CORS middleware for web clients
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Configure appropriately for production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Start cleanup service on startup
@app.on_event("startup")
async def startup_event():
    """Start background services on application startup"""
    start_cleanup_service()

@app.get("/health")
async def health_check():
    return {"status": "healthy", "service": "APK Analyzer", "mode": "local"}

@app.get("/cleanup/stats")
async def get_cleanup_statistics():
    """Get cleanup service statistics"""
    return get_cleanup_stats()

@app.get("/integrations/status")
async def get_integrations_status():
    """Report availability of external integrations (VirusTotal, Gemini)."""
    return integrations_status()

@app.post("/upload")
async def upload_and_analyze(apk: UploadFile = File(...), background_tasks: BackgroundTasks = None):
    if not apk.filename:
        raise HTTPException(400, "No file provided")
    if not apk.filename.endswith(".apk"):
        raise HTTPException(400, "File must be an APK file")
    
    try:
        # Generate unique job ID
        job_id = str(uuid.uuid4())
        
        # Use async upload for better performance
        file_path = await local_storage.upload_file_stream_async(apk.file, apk.filename)
        
        # Create database entry
        db = SessionLocal()
        try:
            job = Job(job_uuid=job_id, status="queued")
            db.add(job)
            db.commit()
            
            def _process_analysis(job_id: str, file_path: str):
                db_bg = SessionLocal()
                try:
                    job_bg = db_bg.query(Job).filter(Job.job_uuid == job_id).first()
                    if not job_bg:
                        return
                    # Stage: starting
                    job_bg.status = "running:starting"
                    job_bg.result = {"progress": {"stage": "starting"}}
                    db_bg.commit()

                    # Stage: download
                    job_bg.status = "running:download"
                    job_bg.result = {"progress": {"stage": "download"}}
                    db_bg.commit()
                    apk_bytes = local_storage.download_file(file_path)

                    # Stage: load_config
                    job_bg.status = "running:load_config"
                    job_bg.result = {"progress": {"stage": "load_config"}}
                    db_bg.commit()
                    config = load_config("config.yaml") if os.path.exists("config.yaml") else load_default_config()

                    # Stage: static_analysis
                    job_bg.status = "running:static_analysis"
                    job_bg.result = {"progress": {"stage": "static_analysis"}}
                    db_bg.commit()
                    analyzer = ApkAnalyzer(config)
                    analysis_result = analyzer.analyze(apk_bytes)

                    # Stage: ml_inference
                    job_bg.status = "running:ml_inference"
                    job_bg.result = {"progress": {"stage": "ml_inference"}}
                    db_bg.commit()
                    ml_score, ml_explanation = predict(analysis_result)
                    # Calculate overall risk score (0-100) from consensus score
                    consensus_score = (
                        (analysis_result.get("final_risk_assessment", {}) or {}).get("consensus_score")
                        if isinstance(analysis_result, dict) else 0.0
                    )
                    if consensus_score is None:
                        consensus_score = (analysis_result.get("consensus_analysis", {}) or {}).get("consensus_score", 0.0)
                    try:
                        overall_risk_score = int(round(float(consensus_score) * 100))
                    except Exception:
                        overall_risk_score = None

                    # Stage: threat_intel (VirusTotal hash lookup)
                    job_bg.status = "running:threat_intel"
                    job_bg.result = {"progress": {"stage": "threat_intel"}}
                    db_bg.commit()
                    vt = vt_lookup_hash(apk_bytes)

                    # Build compact, user-focused result payload
                    static_section = analysis_result.get("static_analysis", {}) or {}
                    behavioral_section = analysis_result.get("behavioral_analysis", {}) or {}
                    trust_section = analysis_result.get("trust_verification", {}) or {}
                    risk_section = analysis_result.get("final_risk_assessment", {}) or {}
                    meta = (static_section.get("metadata") or {})

                    # Extract top findings (max 6)
                    top_findings = []
                    for f in (behavioral_section.get("findings") or [])[:4]:
                        top_findings.append({
                            "type": f.get("type"),
                            "value": f.get("value"),
                            "severity": f.get("severity"),
                            "description": f.get("description")
                        })
                    susp_perms = (static_section.get("permission_analysis", {}) or {}).get("suspicious_permissions", [])
                    for sp in susp_perms[:2]:
                        top_findings.append({
                            "type": "permission",
                            "value": sp.get("permission") if isinstance(sp, dict) else sp,
                            "severity": (sp.get("risk") if isinstance(sp, dict) else "medium")
                        })

                    # Enhanced safety scoring based on trust, consensus, and VirusTotal
                    consensus_score_val = (analysis_result.get("consensus_analysis", {}) or {}).get("consensus_score", 0.0)
                    trust_score_val = float((trust_section.get("trust_score") or 0.0))
                    trust_verdict_val = str(trust_section.get("verdict") or "").lower()
                    is_trusted_flag = bool(trust_section.get("is_trusted", False))
                    
                    # Base safety calculation (inverted consensus risk)
                    base_safety = max(0, min(100, 100 - (consensus_score_val * 100)))
                    
                    # Apply VirusTotal adjustment (small impact)
                    vt_adjusted_safety = vt_adjust_risk(100 - base_safety, vt) if vt.get("enabled") and vt.get("found") else (100 - base_safety)
                    vt_adjusted_safety = max(0, min(100, 100 - vt_adjusted_safety))
                    
                    # Strong trust boost - trust is primary safety indicator
                    if is_trusted_flag or trust_verdict_val == "genuine":
                        safety_score = max(vt_adjusted_safety, 95)
                    elif trust_verdict_val == "likely_genuine":
                        safety_score = max(vt_adjusted_safety, 88)
                    elif trust_score_val >= 0.8:
                        safety_score = max(vt_adjusted_safety, 90)
                    elif trust_score_val >= 0.7:
                        safety_score = max(vt_adjusted_safety, 85)
                    elif trust_score_val >= 0.6:
                        safety_score = max(vt_adjusted_safety, 80)
                    else:
                        safety_score = vt_adjusted_safety

                    response = {
                        "job_id": job_id,
                        "status": "complete",
                        "timestamp": datetime.utcnow().isoformat(),
                        "app": {
                            "name": trust_section.get("app_name") or meta.get("label"),
                            "package": trust_section.get("package_name") or meta.get("package"),
                            "version_name": meta.get("version_name"),
                            "version_code": meta.get("version_code"),
                            "primary_certificate_fingerprint": meta.get("primary_certificate_fingerprint"),
                            "apk_sha256": meta.get("apk_sha256"),
                        },
                        "safety": {
                            "score": safety_score,
                            "confidence": risk_section.get("confidence"),
                        },

                        "virustotal": {"intel": vt},
                        "trust": {
                            "verdict": trust_section.get("verdict"),
                            "is_trusted": trust_section.get("is_trusted"),
                            "confidence": trust_section.get("confidence"),
                        },
                        "top_findings": top_findings,
                        "recommendation": {
                            "immediate_action": (analysis_result.get("recommendations", {}) or {}).get("immediate_action"),
                            "user_guidance": (analysis_result.get("recommendations", {}) or {}).get("user_guidance"),
                            "monitoring_required": (analysis_result.get("recommendations", {}) or {}).get("monitoring_required"),
                        },
                        "forensics": {
                            "permissions": meta.get("permissions"),
                            "activities": meta.get("activities"),
                            "services": meta.get("services"),
                            "receivers": meta.get("receivers"),
                            "intents": static_section.get("all_intents"),
                            "apk_hashes": static_section.get("apk_hashes"),
                            "certificates": [
                                {
                                    "sha1": c.get("sha1_fingerprint"),
                                    "sha256": c.get("sha256_fingerprint"),
                                    "md5": c.get("md5_fingerprint"),
                                    "serial_number": c.get("serial_number"),
                                    "index": c.get("index")
                                }
                                for c in (meta.get("certificates") or [])
                            ],
                            
                        },
                    }

                    # Stage: llm_insights (Gemini 2.5 Flash)
                    job_bg.status = "running:llm_insights"
                    job_bg.result = {"progress": {"stage": "llm_insights"}}
                    db_bg.commit()
                    try:
                        prompt = build_gemini_prompt(response)
                        llm_raw = gemini_insights(prompt)
                        llm_structured = None
                        if isinstance(llm_raw, dict):
                            llm_structured = parse_llm_json(llm_raw.get("summary"))
                        # Keep AI insights minimal and high-signal only
                        if isinstance(llm_structured, dict):
                            ai_min = {
                                "summary": llm_structured.get("summary"),
                                "key_indicators": llm_structured.get("key_indicators"),
                                "forensic_notes": llm_structured.get("forensic_notes"),
                                "confidence": llm_structured.get("confidence"),
                                "final_risk_score": llm_structured.get("final_risk_score"),
                                "recommendation": llm_structured.get("recommendation"),
                                "rationale": llm_structured.get("rationale"),
                            }
                            response["ai_insights"] = ai_min
                            # Optionally reflect LLM score separately without overriding core score
                            # Do not add extra scores; keep single safety score
                        else:
                            # Fallback to a concise text summary only
                            response["ai_insights"] = {
                                "summary": (llm_raw.get("summary") if isinstance(llm_raw, dict) else None)
                            }
                    except Exception as _:
                        response["ai_insights"] = {"error": "LLM invocation failed"}
                    # Stage: finalize
                    job_bg.status = "running:finalize"
                    job_bg.result = {"progress": {"stage": "finalize"}}
                    db_bg.commit()

                    job_bg.result = response
                    job_bg.status = "complete"
                    job_bg.complete_time = datetime.utcnow()
                    db_bg.commit()
                except Exception as e:
                    if 'job_bg' in locals():
                        job_bg.result = {"job_id": job_id, "status": "error", "error": str(e), "timestamp": datetime.utcnow().isoformat()}
                        job_bg.status = "error"
                        job_bg.complete_time = datetime.utcnow()
                        db_bg.commit()
                finally:
                    db_bg.close()
                    
                    try:
                        local_storage.delete_file(file_path)
                        print(f"✅ APK file deleted successfully: {file_path}")
                    except Exception as delete_error:
                        print(f"❌ Warning: Failed to delete APK file {file_path}: {delete_error}")
                    
                    
                    cleanup_old_jobs(keep_count=10)

            if background_tasks is not None:
                background_tasks.add_task(_process_analysis, job_id, file_path)
            else:
                _process_analysis(job_id, file_path)

            return {"message": "File uploaded. Processing started.", "job_id": job_id, "status": "queued"}
                
        finally:
            db.close()
            
    except Exception as e:
        raise HTTPException(500, f"Upload failed: {str(e)}")


@app.get("/result/{job_id}")
def get_result(job_id: str):
    db = SessionLocal()
    try:
        job = db.query(Job).filter(Job.job_uuid == job_id).first()
        if not job:
            raise HTTPException(404, "Job not found")
        
        if job.status == "error":
            return {
                "job_id": job_id,
                "status": "error",
                "error": job.get_result().get("error") if job.get_result() else "Unknown error"
            }
        
        if job.status != "complete":
            current_status = job.status or "queued"
            stage = current_status.split(":", 1)[1] if ":" in current_status else current_status
            progress = None
            try:
                progress = (job.get_result() or {}).get("progress")
            except Exception:
                progress = None
            return {
                "job_id": job_id,
                "status": current_status.split(":", 1)[0] if ":" in current_status else current_status,
                "stage": stage,
                "submit_time": job.submit_time.isoformat() if job.submit_time else None,
                "progress": progress
            }
        
        return {
            "job_id": job_id,
            "status": "complete",
            "submit_time": job.submit_time.isoformat() if job.submit_time else None,
            "complete_time": job.complete_time.isoformat() if job.complete_time else None,
            "result": job.get_result()
        }
    finally:
        db.close()
