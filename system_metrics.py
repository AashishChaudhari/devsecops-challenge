import os
import time
import psutil
from datetime import datetime, timezone

START_TIME = time.time()

def get_system_metrics():
    """Collect current system metrics."""
    cpu = psutil.cpu_percent(interval=0.1)
    memory = psutil.virtual_memory()
    disk = psutil.disk_usage("/")
    uptime_seconds = int(time.time() - START_TIME)

    hours = uptime_seconds // 3600
    minutes = (uptime_seconds % 3600) // 60
    seconds = uptime_seconds % 60

    return {
        "cpu_percent": cpu,
        "memory_percent": memory.percent,
        "memory_used_mb": round(memory.used / 1024 / 1024, 1),
        "memory_total_mb": round(memory.total / 1024 / 1024, 1),
        "disk_percent": disk.percent,
        "disk_used_gb": round(disk.used / 1024 / 1024 / 1024, 2),
        "disk_total_gb": round(disk.total / 1024 / 1024 / 1024, 2),
        "uptime": f"{hours}h {minutes}m {seconds}s",
        "uptime_seconds": uptime_seconds,
        "timestamp": datetime.now(timezone.utc).isoformat()
    }


def get_db_metrics(db_path):
    """Get database file metrics."""
    try:
        if os.path.exists(db_path):
            size_bytes = os.path.getsize(db_path)
            return {
                "size_kb": round(size_bytes / 1024, 2),
                "size_bytes": size_bytes,
                "exists": True
            }
    except Exception:
        pass
    return {"size_kb": 0, "size_bytes": 0, "exists": False}
