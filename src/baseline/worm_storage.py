"""
WORM Storage Module
===================

Provides Write Once Read Many (WORM) storage for manifests
to ensure immutability and prevent tampering.

Supports:
- Local WORM simulation
- AWS S3 with Object Lock
- Azure Blob with Immutability Policy
"""

import logging
import json
from abc import ABC, abstractmethod
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional, Dict, Any, Union

logger = logging.getLogger(__name__)


class WormStorage(ABC):
    """
    Abstract base class for WORM storage backends.
    
    WORM storage ensures that once data is written, it cannot be
    modified or deleted for a specified retention period.
    """
    
    @abstractmethod
    def store(
        self,
        key: str,
        data: bytes,
        metadata: Optional[Dict[str, str]] = None,
    ) -> str:
        """
        Store data with WORM protection.
        
        Args:
            key: Unique key for the data
            data: Data bytes to store
            metadata: Optional metadata
            
        Returns:
            Storage location/identifier
        """
        pass
    
    @abstractmethod
    def retrieve(self, key: str) -> Optional[bytes]:
        """
        Retrieve data by key.
        
        Args:
            key: Key to retrieve
            
        Returns:
            Data bytes or None if not found
        """
        pass
    
    @abstractmethod
    def exists(self, key: str) -> bool:
        """Check if key exists in storage."""
        pass
    
    @abstractmethod
    def get_metadata(self, key: str) -> Optional[Dict[str, Any]]:
        """Get metadata for stored object."""
        pass


class LocalWormStorage(WormStorage):
    """
    Local filesystem WORM storage simulation.
    
    Note: This is a simulation for development/testing.
    For production, use actual WORM storage (S3 Object Lock, Azure Immutable).
    """
    
    def __init__(
        self,
        storage_path: Union[str, Path],
        retention_days: int = 2555,  # ~7 years
    ):
        """
        Initialize local WORM storage.
        
        Args:
            storage_path: Directory for WORM storage
            retention_days: Retention period in days
        """
        self.storage_path = Path(storage_path)
        self.storage_path.mkdir(parents=True, exist_ok=True)
        self.retention_days = retention_days
        self.metadata_file = self.storage_path / ".worm_metadata.json"
        self._metadata: Dict[str, Dict[str, Any]] = {}
        self._load_metadata()
        
        logger.info(
            f"LocalWormStorage initialized: {self.storage_path}, "
            f"retention: {retention_days} days"
        )
    
    def _load_metadata(self):
        """Load metadata from file."""
        if self.metadata_file.exists():
            with open(self.metadata_file, 'r') as f:
                self._metadata = json.load(f)
    
    def _save_metadata(self):
        """Save metadata to file."""
        with open(self.metadata_file, 'w') as f:
            json.dump(self._metadata, f, indent=2)
    
    def _get_file_path(self, key: str) -> Path:
        """Get file path for key."""
        safe_key = key.replace("/", "_").replace("\\", "_")
        return self.storage_path / safe_key
    
    def _is_locked(self, key: str) -> bool:
        """Check if object is still within retention period."""
        if key not in self._metadata:
            return False
        
        lock_until = datetime.fromisoformat(self._metadata[key]["lock_until"])
        return datetime.utcnow() < lock_until
    
    def store(
        self,
        key: str,
        data: bytes,
        metadata: Optional[Dict[str, str]] = None,
    ) -> str:
        """Store data with WORM protection."""
        file_path = self._get_file_path(key)
        
        # Check if already exists and locked
        if file_path.exists() and self._is_locked(key):
            logger.warning(f"Cannot overwrite locked WORM object: {key}")
            raise ValueError(f"Object {key} is locked and cannot be modified")
        
        # Write data
        with open(file_path, 'wb') as f:
            f.write(data)
        
        # Update metadata
        lock_until = datetime.utcnow() + timedelta(days=self.retention_days)
        self._metadata[key] = {
            "created_at": datetime.utcnow().isoformat(),
            "lock_until": lock_until.isoformat(),
            "size": len(data),
            "user_metadata": metadata or {},
        }
        self._save_metadata()
        
        logger.info(f"Stored WORM object: {key}, locked until {lock_until.date()}")
        return str(file_path)
    
    def retrieve(self, key: str) -> Optional[bytes]:
        """Retrieve data by key."""
        file_path = self._get_file_path(key)
        
        if not file_path.exists():
            return None
        
        with open(file_path, 'rb') as f:
            return f.read()
    
    def exists(self, key: str) -> bool:
        """Check if key exists."""
        return self._get_file_path(key).exists()
    
    def get_metadata(self, key: str) -> Optional[Dict[str, Any]]:
        """Get metadata for object."""
        return self._metadata.get(key)
    
    def delete(self, key: str) -> bool:
        """
        Attempt to delete object (fails if locked).
        
        Args:
            key: Key to delete
            
        Returns:
            True if deleted
            
        Raises:
            ValueError if object is locked
        """
        if self._is_locked(key):
            raise ValueError(f"Cannot delete locked WORM object: {key}")
        
        file_path = self._get_file_path(key)
        if file_path.exists():
            file_path.unlink()
            del self._metadata[key]
            self._save_metadata()
            logger.info(f"Deleted WORM object: {key}")
            return True
        return False


class S3WormStorage(WormStorage):
    """
    AWS S3 WORM storage with Object Lock.
    
    Uses S3 Object Lock for compliance-grade immutability.
    Supports GOVERNANCE and COMPLIANCE modes.
    
    Prerequisites:
    - S3 bucket with Object Lock enabled
    - Appropriate IAM permissions
    """
    
    def __init__(
        self,
        bucket_name: str,
        region: str = "us-east-1",
        object_lock_mode: str = "GOVERNANCE",  # or "COMPLIANCE"
        retention_days: int = 2555,
        prefix: str = "dicom-integrity/",
    ):
        """
        Initialize S3 WORM storage.
        
        Args:
            bucket_name: S3 bucket name
            region: AWS region
            object_lock_mode: GOVERNANCE or COMPLIANCE
            retention_days: Retention period in days
            prefix: Object key prefix
        """
        self.bucket_name = bucket_name
        self.region = region
        self.object_lock_mode = object_lock_mode
        self.retention_days = retention_days
        self.prefix = prefix
        
        try:
            import boto3
            self.s3_client = boto3.client('s3', region_name=region)
        except ImportError:
            raise ImportError("boto3 is required for S3 WORM storage")
        
        logger.info(
            f"S3WormStorage initialized: {bucket_name}, "
            f"mode: {object_lock_mode}, retention: {retention_days} days"
        )
    
    def _get_object_key(self, key: str) -> str:
        """Get full S3 object key."""
        return f"{self.prefix}{key}"
    
    def store(
        self,
        key: str,
        data: bytes,
        metadata: Optional[Dict[str, str]] = None,
    ) -> str:
        """Store data with S3 Object Lock."""
        from datetime import timezone
        
        object_key = self._get_object_key(key)
        retention_until = datetime.now(timezone.utc) + timedelta(days=self.retention_days)
        
        # Put object with Object Lock retention
        self.s3_client.put_object(
            Bucket=self.bucket_name,
            Key=object_key,
            Body=data,
            Metadata=metadata or {},
            ObjectLockMode=self.object_lock_mode,
            ObjectLockRetainUntilDate=retention_until,
        )
        
        location = f"s3://{self.bucket_name}/{object_key}"
        logger.info(f"Stored S3 WORM object: {location}")
        return location
    
    def retrieve(self, key: str) -> Optional[bytes]:
        """Retrieve data from S3."""
        try:
            response = self.s3_client.get_object(
                Bucket=self.bucket_name,
                Key=self._get_object_key(key),
            )
            return response['Body'].read()
        except self.s3_client.exceptions.NoSuchKey:
            return None
    
    def exists(self, key: str) -> bool:
        """Check if object exists in S3."""
        try:
            self.s3_client.head_object(
                Bucket=self.bucket_name,
                Key=self._get_object_key(key),
            )
            return True
        except:
            return False
    
    def get_metadata(self, key: str) -> Optional[Dict[str, Any]]:
        """Get S3 object metadata."""
        try:
            response = self.s3_client.head_object(
                Bucket=self.bucket_name,
                Key=self._get_object_key(key),
            )
            return {
                "content_length": response.get("ContentLength"),
                "last_modified": response.get("LastModified").isoformat() if response.get("LastModified") else None,
                "object_lock_mode": response.get("ObjectLockMode"),
                "object_lock_retain_until": response.get("ObjectLockRetainUntilDate").isoformat() if response.get("ObjectLockRetainUntilDate") else None,
                "user_metadata": response.get("Metadata", {}),
            }
        except:
            return None


class AzureWormStorage(WormStorage):
    """
    Azure Blob WORM storage with Immutability Policy.
    
    Uses Azure Blob immutability policies for compliance.
    """
    
    def __init__(
        self,
        connection_string: str,
        container_name: str,
        retention_days: int = 2555,
        prefix: str = "dicom-integrity/",
    ):
        """
        Initialize Azure WORM storage.
        
        Args:
            connection_string: Azure storage connection string
            container_name: Blob container name
            retention_days: Retention period in days
            prefix: Blob name prefix
        """
        self.container_name = container_name
        self.retention_days = retention_days
        self.prefix = prefix
        
        try:
            from azure.storage.blob import BlobServiceClient
            self.blob_service = BlobServiceClient.from_connection_string(connection_string)
            self.container_client = self.blob_service.get_container_client(container_name)
        except ImportError:
            raise ImportError("azure-storage-blob is required for Azure WORM storage")
        
        logger.info(
            f"AzureWormStorage initialized: {container_name}, "
            f"retention: {retention_days} days"
        )
    
    def _get_blob_name(self, key: str) -> str:
        """Get full blob name."""
        return f"{self.prefix}{key}"
    
    def store(
        self,
        key: str,
        data: bytes,
        metadata: Optional[Dict[str, str]] = None,
    ) -> str:
        """Store data with immutability policy."""
        from azure.storage.blob import ImmutabilityPolicy
        
        blob_name = self._get_blob_name(key)
        blob_client = self.container_client.get_blob_client(blob_name)
        
        # Upload blob
        blob_client.upload_blob(data, metadata=metadata, overwrite=False)
        
        # Set immutability policy
        expiry_time = datetime.utcnow() + timedelta(days=self.retention_days)
        immutability_policy = ImmutabilityPolicy(
            expiry_time=expiry_time,
            policy_mode="unlocked",  # or "locked" for stricter
        )
        blob_client.set_immutability_policy(immutability_policy)
        
        location = f"azure://{self.container_name}/{blob_name}"
        logger.info(f"Stored Azure WORM blob: {location}")
        return location
    
    def retrieve(self, key: str) -> Optional[bytes]:
        """Retrieve data from Azure."""
        try:
            blob_client = self.container_client.get_blob_client(self._get_blob_name(key))
            return blob_client.download_blob().readall()
        except:
            return None
    
    def exists(self, key: str) -> bool:
        """Check if blob exists."""
        blob_client = self.container_client.get_blob_client(self._get_blob_name(key))
        return blob_client.exists()
    
    def get_metadata(self, key: str) -> Optional[Dict[str, Any]]:
        """Get blob metadata."""
        try:
            blob_client = self.container_client.get_blob_client(self._get_blob_name(key))
            props = blob_client.get_blob_properties()
            return {
                "size": props.size,
                "created": props.creation_time.isoformat() if props.creation_time else None,
                "immutability_policy": {
                    "expiry_time": props.immutability_policy.expiry_time.isoformat() if props.immutability_policy else None,
                    "policy_mode": props.immutability_policy.policy_mode if props.immutability_policy else None,
                },
                "user_metadata": props.metadata,
            }
        except:
            return None
