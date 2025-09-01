#!/usr/bin/env python3
"""
Production server startup script for APK Analyzer

This module provides a production-ready server startup script with comprehensive
health checks, configuration validation, and graceful error handling.
"""
import logging
import os
import signal
import sys
import time
from pathlib import Path

import uvicorn
from worker.shared.integrations import integrations_status
from dotenv import load_dotenv


# Configure logging: console INFO+, file ERROR+ only
root_logger = logging.getLogger()
root_logger.setLevel(logging.INFO)

# Avoid duplicate handlers if reloaded
root_logger.handlers = []

_formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')

_console_handler = logging.StreamHandler(sys.stdout)
_console_handler.setLevel(logging.INFO)
_console_handler.setFormatter(_formatter)
root_logger.addHandler(_console_handler)

# Only persist important faults/errors
_error_file_handler = logging.FileHandler('logs/error.log', mode='a')
_error_file_handler.setLevel(logging.ERROR)
_error_file_handler.setFormatter(_formatter)
root_logger.addHandler(_error_file_handler)

logger = logging.getLogger(__name__)


class ServerStartupError(Exception):
    """Custom exception for server startup failures."""
    pass


class DependencyChecker:
    """Handles dependency validation with detailed error reporting."""
    
    REQUIRED_PACKAGES = {
        'androguard': 'androguard>=3.4.0',
        'fastapi': 'fastapi>=0.100.0',
        'sqlalchemy': 'sqlalchemy>=2.0.0',
        'uvicorn': 'uvicorn[standard]>=0.23.0',
        'pydantic': 'pydantic>=2.0.0',
        'requests': 'requests>=2.0.0',
    }
    
    @classmethod
    def check_dependencies(cls) -> bool:
        """
        Validate all required dependencies are available.
        
        Returns:
            bool: True if all dependencies are available, False otherwise.
            
        Raises:
            ServerStartupError: If critical dependencies are missing.
        """
        missing_packages = []
        
        for package, requirement in cls.REQUIRED_PACKAGES.items():
            try:
                __import__(package)
                logger.debug(f"{package} available")
            except ImportError:
                missing_packages.append(requirement)
                logger.error(f"Missing package: {package}")
        
        if missing_packages:
            error_msg = (
                f"Missing required dependencies: {', '.join(missing_packages)}\n"
                f"Install with: pip install {' '.join(missing_packages)}"
            )
            logger.error(error_msg)
            raise ServerStartupError(error_msg)
        
        # Soft-check for google-generativeai (optional)
        try:
            __import__('google.generativeai')
            logger.info("Optional dependency available: google-generativeai (Gemini)")
        except Exception:
            logger.info("Optional dependency missing: google-generativeai (Gemini) – LLM insights will be disabled")

        logger.info("All dependencies validated")
        return True


class FileSystemChecker:
    """Handles file system validation and setup."""
    
    REQUIRED_FILES = [
        "apk_analyzer/analyzers/static_analyzer.py",
        "apk_analyzer/config.py",
        "apk_analyzer/models.py",
        "model/model.py",
        "api/main.py",
        "worker/shared/local_db.py",
        "worker/shared/local_storage.py",
        "worker/shared/integrations.py",
    ]
    
    REQUIRED_DIRECTORIES = [
        "uploads",
        "temp", 
        "logs",
        "data",
        "cache"
    ]
    
    @classmethod
    def validate_files(cls) -> bool:
        """
        Validate all required files exist.
        
        Returns:
            bool: True if all files exist, False otherwise.
            
        Raises:
            ServerStartupError: If critical files are missing.
        """
        missing_files = []
        
        for file_path in cls.REQUIRED_FILES:
            path = Path(file_path)
            if not path.exists():
                missing_files.append(file_path)
                logger.error(f"Missing file: {file_path}")
            elif not path.is_file():
                missing_files.append(file_path)
                logger.error(f"Path exists but is not a file: {file_path}")
        
        if missing_files:
            error_msg = f"Missing required files: {missing_files}"
            logger.error(error_msg)
            raise ServerStartupError(error_msg)
        
        logger.info("All required files validated")
        return True
    
    @classmethod
    def setup_directories(cls) -> bool:
        """
        Create required directories with proper permissions.
        
        Returns:
            bool: True if directories were created successfully.
            
        Raises:
            ServerStartupError: If directory creation fails.
        """
        try:
            for directory in cls.REQUIRED_DIRECTORIES:
                path = Path(directory)
                path.mkdir(mode=0o755, parents=True, exist_ok=True)
                
                # Verify directory is writable
                test_file = path / ".write_test"
                try:
                    test_file.touch()
                    test_file.unlink()
                except (PermissionError, OSError) as e:
                    raise ServerStartupError(f"Directory {directory} is not writable: {e}")
                
                logger.debug(f"Directory ready: {directory}")
            
            logger.info("All directories created/verified")
            return True
            
        except Exception as e:
            error_msg = f"Failed to setup directories: {e}"
            logger.error(error_msg)
            raise ServerStartupError(error_msg)


class ConfigurationManager:
    """Manages server configuration with validation."""
    
    def __init__(self):
        self.host = self._get_host()
        self.port = self._get_port()
        self.workers = self._get_workers()
        self.environment = self._get_environment()
        self.log_level = self._get_log_level()
        self.reload = self._get_reload_setting()
    
    def _get_host(self) -> str:
        """Get and validate host configuration."""
        host = os.getenv("HOST", "0.0.0.0")
        if not host:
            raise ServerStartupError("HOST cannot be empty")
        return host
    
    def _get_port(self) -> int:
        """Get and validate port configuration."""
        try:
            port = int(os.getenv("PORT", "8000"))
            if not (1 <= port <= 65535):
                raise ValueError("Port must be between 1 and 65535")
            return port
        except ValueError as e:
            raise ServerStartupError(f"Invalid PORT configuration: {e}")
    
    def _get_workers(self) -> int:
        """Get and validate worker count."""
        try:
            workers = int(os.getenv("WORKERS", "1"))
            if workers < 1:
                raise ValueError("Workers must be at least 1")
            if workers > 8:  # Reasonable upper limit
                logger.warning(f"High worker count ({workers}) may impact performance")
            return workers
        except ValueError as e:
            raise ServerStartupError(f"Invalid WORKERS configuration: {e}")
    
    def _get_environment(self) -> str:
        """Get environment setting."""
        env = os.getenv("ENVIRONMENT", "production").lower()
        if env not in ["development", "staging", "production"]:
            logger.warning(f"Unknown environment '{env}', defaulting to production")
            return "production"
        return env
    
    def _get_log_level(self) -> str:
        """Get log level based on environment."""
        level = os.getenv("LOG_LEVEL", "").upper()
        if level in ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]:
            return level.lower()
        
        # Default based on environment
        return "debug" if self.environment == "development" else "info"
    
    def _get_reload_setting(self) -> bool:
        """Get reload setting based on environment."""
        reload_env = os.getenv("RELOAD", "").lower()
        if reload_env in ["true", "1", "yes"]:
            return True
        elif reload_env in ["false", "0", "no"]:
            return False
        
        # Default based on environment
        return self.environment == "development"
    
    def validate(self) -> bool:
        """Validate complete configuration."""
        logger.info("Server Configuration:")
        logger.info(f"   Host: {self.host}")
        logger.info(f"   Port: {self.port}")
        logger.info(f"   Workers: {self.workers}")
        logger.info(f"   Environment: {self.environment}")
        logger.info(f"   Log Level: {self.log_level}")
        logger.info(f"   Reload: {self.reload}")
        
        return True


class ServerManager:
    """Manages server lifecycle with graceful shutdown."""
    
    def __init__(self, config: ConfigurationManager):
        self.config = config
        self.server_process = None
        self._setup_signal_handlers()
    
    def _setup_signal_handlers(self):
        """Setup graceful shutdown signal handlers."""
        def signal_handler(signum, frame):
            logger.info(f"Received signal {signum}, initiating graceful shutdown...")
            self._graceful_shutdown()
        
        signal.signal(signal.SIGINT, signal_handler)
        signal.signal(signal.SIGTERM, signal_handler)
    
    def _graceful_shutdown(self):
        """Perform graceful shutdown."""
        logger.info("Initiating graceful shutdown...")
        
        # Give processes time to finish current requests
        time.sleep(2)
        
        logger.info("Server shutdown complete")
        sys.exit(0)
    
    def start(self):
        """Start the server with comprehensive error handling."""
        try:
            logger.info("Server endpoints:")
            logger.info(f"   Local: http://localhost:{self.config.port}")
            logger.info(f"   Network: http://{self.config.host}:{self.config.port}")
            logger.info(f"   Health Check: http://{self.config.host}:{self.config.port}/health")
            logger.info(f"   Upload: http://{self.config.host}:{self.config.port}/upload")
            
            logger.info("=" * 60)
            logger.info("Starting server... Press Ctrl+C to stop")
            logger.info("=" * 60)
            
            uvicorn.run(
                "api.main:app",
                host=self.config.host,
                port=self.config.port,
                workers=self.config.workers,
                log_level=self.config.log_level,
                access_log=True,
                reload=self.config.reload,
                server_header=False,  # Security: don't expose server info
                date_header=False,    # Security: don't expose date
                # Performance optimizations
                timeout_keep_alive=30,  # Keep connections alive for 30s
                timeout_graceful_shutdown=10,  # Graceful shutdown timeout
                limit_concurrency=1000,  # Max concurrent connections
                limit_max_requests=10000,  # Max requests per worker before restart
                # Enable HTTP/2 for better multiplexing
                http="h11",  # Use h11 for better performance
                # Optimize for large file uploads
                loop="asyncio",  # Use asyncio event loop
            )
            
        except Exception as e:
            logger.error(f"Server failed to start: {e}")
            raise ServerStartupError(f"Server startup failed: {e}")


def perform_startup_checks():
    """Perform all startup validation checks."""
    logger.info("Starting APK Analyzer Server...")
    logger.info("=" * 60)
    
    try:
        # Load environment from .env if present
        try:
            env_loaded = load_dotenv()
            if env_loaded:
                logger.info("Loaded environment variables from .env")
            else:
                logger.debug("No .env file found or already loaded")
        except Exception as e:
            logger.warning(f"Failed to load .env: {e}")
        # Check dependencies
        DependencyChecker.check_dependencies()
        
        # Validate file system
        FileSystemChecker.validate_files()
        FileSystemChecker.setup_directories()
        
        # Log integrations availability (non-fatal)
        try:
            status = integrations_status()
            logger.info("Integrations:")
            logger.info(f"   VirusTotal configured: {status.get('virustotal', {}).get('configured')}")
            logger.info(f"   Gemini configured: {status.get('gemini', {}).get('configured')}  library_present: {status.get('gemini', {}).get('library_present')}")
        except Exception as e:
            logger.warning(f"Integrations status unavailable: {e}")

        logger.info("All startup checks passed")
        
    except ServerStartupError as e:
        logger.error(f"Startup check failed: {e}")
        sys.exit(1)
    except Exception as e:
        logger.error(f"Unexpected error during startup checks: {e}")
        sys.exit(1)


def main():
    """
    Main entry point for the APK Analyzer server.
    
    Performs comprehensive startup validation and launches the server
    with production-ready configuration.
    """
    try:
        # Perform startup checks
        perform_startup_checks()
        
        # Initialize configuration
        config = ConfigurationManager()
        config.validate()
        
        # Start server
        server = ServerManager(config)
        server.start()
        
    except KeyboardInterrupt:
        logger.info("Server stopped by user")
    except ServerStartupError as e:
        logger.error(f"Server startup failed: {e}")
        sys.exit(1)
    except Exception as e:
        logger.error(f"Unexpected error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
