import os
import shutil
import asyncio
import aiofiles
from pathlib import Path
from datetime import datetime

class LocalStorage:
    def __init__(self):
        self.storage_path = Path(os.getenv("LOCAL_STORAGE_PATH", "local_data/uploads"))
        self.storage_path.mkdir(parents=True, exist_ok=True)
    
    def upload_file(self, file_data: bytes, filename: str) -> str:
        """Upload file to local storage"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_filename = f"{timestamp}_{filename.replace(' ', '_')}"
        file_path = self.storage_path / safe_filename
        
        with open(file_path, 'wb') as f:
            f.write(file_data)
        
        return str(file_path)

    def upload_file_stream(self, fileobj, filename: str, chunk_size: int = 8 * 1024 * 1024) -> str:
        """Stream upload from a file-like object to avoid loading into memory."""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_filename = f"{timestamp}_{filename.replace(' ', '_')}"
        file_path = self.storage_path / safe_filename
        
        # Use buffered I/O for better performance
        with open(file_path, 'wb', buffering=64 * 1024) as out:
            while True:
                chunk = fileobj.read(chunk_size)
                if not chunk:
                    break
                out.write(chunk)
        return str(file_path)
    
    async def upload_file_stream_async(self, fileobj, filename: str, chunk_size: int = 8 * 1024 * 1024, progress_callback=None) -> str:
        """Async stream upload from a file-like object for non-blocking I/O."""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_filename = f"{timestamp}_{filename.replace(' ', '_')}"
        file_path = self.storage_path / safe_filename
        
        total_bytes = 0
        # Use async file operations for better concurrency
        async with aiofiles.open(file_path, 'wb') as out:
            while True:
                chunk = fileobj.read(chunk_size)
                if not chunk:
                    break
                await out.write(chunk)
                total_bytes += len(chunk)
                
                # Call progress callback if provided
                if progress_callback:
                    await progress_callback(total_bytes, len(chunk))
                    
        return str(file_path)
    
    def download_file(self, file_path: str) -> bytes:
        """Download file from local storage"""
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")
        
        with open(path, 'rb') as f:
            return f.read()
    
    def delete_file(self, file_path: str):
        """Delete file from local storage"""
        path = Path(file_path)
        if path.exists():
            path.unlink()

# Global instance
local_storage = LocalStorage()
