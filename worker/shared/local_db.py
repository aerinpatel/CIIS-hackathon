from sqlalchemy import Column, Integer, String, DateTime, JSON, create_engine, desc
from sqlalchemy.orm import declarative_base, sessionmaker
from datetime import datetime
import os
import json

# Use SQLite for local development
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///local_data/apks.db")
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False} if "sqlite" in DATABASE_URL else {})
SessionLocal = sessionmaker(bind=engine)
Base = declarative_base()

class Job(Base):
    __tablename__ = "jobs"
    id = Column(Integer, primary_key=True, index=True)
    job_uuid = Column(String, unique=True, index=True)
    status = Column(String, default="queued")
    submit_time = Column(DateTime, default=datetime.utcnow)
    complete_time = Column(DateTime, nullable=True)
    result = Column(JSON, nullable=True)
    
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        # Handle SQLite JSON serialization
        if "result" in kwargs and isinstance(kwargs["result"], dict):
            self.result = json.dumps(kwargs["result"])
    
    def get_result(self):
        """Get result as dict, handling SQLite JSON storage"""
        if self.result:
            if isinstance(self.result, str):
                try:
                    return json.loads(self.result)
                except:
                    return {"error": "Invalid JSON in result"}
            return self.result
        return None

def cleanup_old_jobs(keep_count=10):
    """Keep only the last N jobs, delete the rest"""
    db = SessionLocal()
    try:
        # Get total count
        total_count = db.query(Job).count()
        
        if total_count <= keep_count:
            return {"deleted": 0, "kept": total_count}
        
        # Get the IDs of the last N jobs (most recent by submit_time)
        latest_jobs = db.query(Job.id).order_by(desc(Job.submit_time)).limit(keep_count).all()
        latest_job_ids = [job.id for job in latest_jobs]
        
        # Delete all jobs except the latest N
        deleted_count = db.query(Job).filter(~Job.id.in_(latest_job_ids)).delete()
        db.commit()
        
        print(f"🗑️  Database cleanup: Deleted {deleted_count} old jobs, kept {keep_count} most recent")
        return {"deleted": deleted_count, "kept": keep_count}
        
    except Exception as e:
        db.rollback()
        print(f"❌ Database cleanup failed: {e}")
        return {"deleted": 0, "kept": 0, "error": str(e)}
    finally:
        db.close()
