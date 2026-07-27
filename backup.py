#!/usr/bin/env python3
"""
Automated SQLite database backup to AWS S3.
Run manually: python3 backup.py
Run on schedule: add to crontab on EC2
"""

import os
import sys
import gzip
import shutil
import logging
import boto3
from datetime import datetime, timezone, timedelta
from botocore.exceptions import ClientError
from dotenv import load_dotenv

load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s"
)
log = logging.getLogger(__name__)

# Configuration
DB_PATH = os.environ.get("DB_PATH", "app.db")
S3_BUCKET = os.environ.get("S3_BACKUP_BUCKET", "")
AWS_ACCESS_KEY_ID = os.environ.get("AWS_ACCESS_KEY_ID", "")
AWS_SECRET_ACCESS_KEY = os.environ.get("AWS_SECRET_ACCESS_KEY", "")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
RETENTION_DAYS = int(os.environ.get("BACKUP_RETENTION_DAYS", "30"))


def create_backup():
    """Create a compressed copy of the SQLite database."""
    if not os.path.exists(DB_PATH):
        log.error(f"Database not found at {DB_PATH}")
        return None

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    backup_filename = f"app_backup_{timestamp}.db.gz"
    backup_path = f"/tmp/{backup_filename}"

    try:
        with open(DB_PATH, "rb") as f_in:
            with gzip.open(backup_path, "wb") as f_out:
                shutil.copyfileobj(f_in, f_out)

        size_kb = os.path.getsize(backup_path) / 1024
        log.info(f"Created compressed backup: {backup_filename} ({size_kb:.1f} KB)")
        return backup_path, backup_filename

    except Exception as e:
        log.error(f"Failed to create backup: {e}")
        return None


def upload_to_s3(backup_path, backup_filename):
    """Upload the backup file to S3."""
    if not S3_BUCKET:
        log.error("S3_BACKUP_BUCKET environment variable not set")
        return False

    if not AWS_ACCESS_KEY_ID or not AWS_SECRET_ACCESS_KEY:
        log.error("AWS credentials not set")
        return False

    try:
        s3 = boto3.client(
            "s3",
            region_name=AWS_REGION,
            aws_access_key_id=AWS_ACCESS_KEY_ID,
            aws_secret_access_key=AWS_SECRET_ACCESS_KEY
        )

        s3_key = f"backups/{backup_filename}"

        s3.upload_file(
            backup_path,
            S3_BUCKET,
            s3_key,
            ExtraArgs={
                "ServerSideEncryption": "AES256",
                "Metadata": {
                    "source": "devsecops-challenge",
                    "db_path": DB_PATH
                }
            }
        )

        log.info(f"Uploaded to s3://{S3_BUCKET}/{s3_key}")
        return True

    except ClientError as e:
        log.error(f"S3 upload failed: {e}")
        return False


def delete_old_backups():
    """Delete backups older than RETENTION_DAYS."""
    if not S3_BUCKET:
        return

    try:
        s3 = boto3.client(
            "s3",
            region_name=AWS_REGION,
            aws_access_key_id=AWS_ACCESS_KEY_ID,
            aws_secret_access_key=AWS_SECRET_ACCESS_KEY
        )

        cutoff = datetime.now(timezone.utc) - timedelta(days=RETENTION_DAYS)
        response = s3.list_objects_v2(Bucket=S3_BUCKET, Prefix="backups/")

        if "Contents" not in response:
            log.info("No existing backups found")
            return

        deleted = 0
        for obj in response["Contents"]:
            if obj["LastModified"] < cutoff:
                s3.delete_object(Bucket=S3_BUCKET, Key=obj["Key"])
                log.info(f"Deleted old backup: {obj['Key']}")
                deleted += 1

        if deleted == 0:
            log.info(f"No backups older than {RETENTION_DAYS} days found")
        else:
            log.info(f"Deleted {deleted} old backup(s)")

    except ClientError as e:
        log.error(f"Failed to delete old backups: {e}")


def list_backups():
    """List all backups in S3."""
    if not S3_BUCKET:
        log.error("S3_BACKUP_BUCKET not set")
        return

    try:
        s3 = boto3.client(
            "s3",
            region_name=AWS_REGION,
            aws_access_key_id=AWS_ACCESS_KEY_ID,
            aws_secret_access_key=AWS_SECRET_ACCESS_KEY
        )

        response = s3.list_objects_v2(Bucket=S3_BUCKET, Prefix="backups/")

        if "Contents" not in response:
            print("No backups found")
            return

        print(f"\nBackups in s3://{S3_BUCKET}/backups/:")
        total_size = 0
        for obj in sorted(response["Contents"], key=lambda x: x["LastModified"]):
            size_kb = obj["Size"] / 1024
            total_size += obj["Size"]
            age = datetime.now(timezone.utc) - obj["LastModified"]
            print(f"  {obj['Key']} — {size_kb:.1f}KB — {age.days}d ago")

        print(f"\nTotal: {len(response['Contents'])} backups, {total_size/1024:.1f}KB")

    except ClientError as e:
        log.error(f"Failed to list backups: {e}")


def restore_latest():
    """Download and restore the most recent backup."""
    if not S3_BUCKET:
        log.error("S3_BACKUP_BUCKET not set")
        return False

    try:
        s3 = boto3.client(
            "s3",
            region_name=AWS_REGION,
            aws_access_key_id=AWS_ACCESS_KEY_ID,
            aws_secret_access_key=AWS_SECRET_ACCESS_KEY
        )

        response = s3.list_objects_v2(Bucket=S3_BUCKET, Prefix="backups/")

        if "Contents" not in response:
            log.error("No backups found in S3")
            return False

        latest = max(response["Contents"], key=lambda x: x["LastModified"])
        log.info(f"Restoring from: {latest['Key']}")

        gz_path = "/tmp/restore.db.gz"
        s3.download_file(S3_BUCKET, latest["Key"], gz_path)

        restore_path = f"{DB_PATH}.restored"
        with gzip.open(gz_path, "rb") as f_in:
            with open(restore_path, "wb") as f_out:
                shutil.copyfileobj(f_in, f_out)

        log.info(f"Restored to: {restore_path}")
        log.info(f"To activate: mv {restore_path} {DB_PATH}")
        return True

    except ClientError as e:
        log.error(f"Restore failed: {e}")
        return False


def main():
    command = sys.argv[1] if len(sys.argv) > 1 else "backup"

    if command == "backup":
        log.info("Starting database backup...")
        result = create_backup()
        if result:
            backup_path, backup_filename = result
            success = upload_to_s3(backup_path, backup_filename)
            os.remove(backup_path)
            if success:
                delete_old_backups()
                log.info("Backup complete")
            else:
                log.error("Backup upload failed")
                sys.exit(1)
        else:
            sys.exit(1)

    elif command == "list":
        list_backups()

    elif command == "restore":
        restore_latest()

    else:
        print("Usage: python3 backup.py [backup|list|restore]")
        sys.exit(1)


if __name__ == "__main__":
    main()
