"""
Lightweight Cleanup Service for APK Analyzer
Integrated into the main application for automatic APK cleanup.
"""

import os
import time
import threading
from pathlib import Path
from datetime import datetime, timedelta
import logging

logger = logging.getLogger(__name__)

class CleanupService:
    """Lightweight cleanup service for APK files"""
    
    def __init__(self, uploads_path="local_data/uploads", retention_minutes=30):
        self.uploads_path = Path(uploads_path)
        self.retention_minutes = retention_minutes
        self.running = False
        self.cleanup_thread = None
        
    def start(self):
        """Start the cleanup service in background thread"""
        if self.running:
            logger.info("Cleanup service already running")
            return
            
        self.running = True
        self.cleanup_thread = threading.Thread(target=self._cleanup_loop, daemon=True)
        self.cleanup_thread.start()
        logger.info(f"Cleanup service started (retention: {self.retention_minutes} minutes)")
        
    def stop(self):
        """Stop the cleanup service"""
        self.running = False
        if self.cleanup_thread:
            self.cleanup_thread.join(timeout=5)
        logger.info("Cleanup service stopped")
        
    def _cleanup_loop(self):
        """Main cleanup loop"""
        while self.running:
            try:
                self._cleanup_old_files()
                # Sleep for 5 minutes between cleanup checks
                time.sleep(300)
            except Exception as e:
                logger.error(f"Cleanup error: {e}")
                time.sleep(60)  # Shorter sleep on error
                
    def _cleanup_old_files(self):
        """Remove APK files older than retention period"""
        if not self.uploads_path.exists():
            return
            
        cutoff_time = datetime.now() - timedelta(minutes=self.retention_minutes)
        deleted_count = 0
        total_size_freed = 0
        
        for file_path in self.uploads_path.glob('*.apk'):
            try:
                # Extract timestamp from filename (format: YYYYMMDD_HHMMSS_filename.apk)
                filename = file_path.name
                if '_' in filename:
                    timestamp_str = filename.split('_')[0] + '_' + filename.split('_')[1]
                    try:
                        file_time = datetime.strptime(timestamp_str, '%Y%m%d_%H%M%S')
                        
                        if file_time < cutoff_time:
                            file_size = file_path.stat().st_size
                            file_path.unlink()
                            deleted_count += 1
                            total_size_freed += file_size
                            logger.debug(f"Deleted old APK: {filename} (age: {(datetime.now() - file_time).total_seconds() / 60:.1f} minutes)")
                            
                    except ValueError:
                        logger.warning(f"Could not parse timestamp from filename: {filename}")
                        
            except Exception as e:
                logger.error(f"Error deleting file {file_path}: {e}")
                
        if deleted_count > 0:
            logger.info(f"Cleanup: {deleted_count} files deleted, {total_size_freed / (1024*1024):.1f}MB freed")
            
    def get_stats(self):
        """Get current storage statistics"""
        stats = {
            'uploads_path': str(self.uploads_path),
            'apk_files_count': 0,
            'total_apk_size_mb': 0,
            'oldest_file_age_minutes': 0,
            'newest_file_age_minutes': 0
        }
        
        if self.uploads_path.exists():
            apk_files = list(self.uploads_path.glob('*.apk'))
            stats['apk_files_count'] = len(apk_files)
            
            if apk_files:
                total_size = sum(f.stat().st_size for f in apk_files)
                stats['total_apk_size_mb'] = total_size / (1024*1024)
                
                # Get file ages in minutes
                now = datetime.now()
                file_ages = []
                
                for file_path in apk_files:
                    try:
                        filename = file_path.name
                        if '_' in filename:
                            timestamp_str = filename.split('_')[0] + '_' + filename.split('_')[1]
                            file_time = datetime.strptime(timestamp_str, '%Y%m%d_%H%M%S')
                            age = (now - file_time).total_seconds() / 60  # minutes
                            file_ages.append(age)
                    except:
                        pass
                
                if file_ages:
                    stats['oldest_file_age_minutes'] = max(file_ages)
                    stats['newest_file_age_minutes'] = min(file_ages)
        
        return stats

# Global cleanup service instance
cleanup_service = CleanupService()

def start_cleanup_service():
    """Start the global cleanup service"""
    cleanup_service.start()

def stop_cleanup_service():
    """Stop the global cleanup service"""
    cleanup_service.stop()

def get_cleanup_stats():
    """Get cleanup service statistics"""
    return cleanup_service.get_stats()
