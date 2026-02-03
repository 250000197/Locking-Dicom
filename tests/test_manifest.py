"""
Manifest Service Tests
======================

Unit tests for the manifest service.
"""

import pytest
import tempfile
import os
import json
from pathlib import Path
from datetime import datetime

from src.baseline.manifest_service import (
    ManifestService,
    Manifest,
    SeriesManifest,
    InstanceEntry,
)


class TestManifestService:
    """Tests for ManifestService class."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.temp_dir = tempfile.mkdtemp()
        self.service = ManifestService(
            storage_path=self.temp_dir,
            hmac_secret=b"test_hmac_key_12345",
        )
    
    def teardown_method(self):
        """Clean up test fixtures."""
        import shutil
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    def test_create_instance_entry(self):
        """Test creating an instance entry."""
        entry = InstanceEntry(
            sop_instance_uid="1.2.3.4.5",
            hash_algo="SHA-256",
            scope="full-file",
            digest_hex="abc123def456",
            file_size=1024,
        )
        
        assert entry is not None
        assert entry.sop_instance_uid == "1.2.3.4.5"
        assert entry.digest_hex == "abc123def456"
        assert entry.hash_algo == "SHA-256"
        assert entry.file_size == 1024
    
    def test_create_series_manifest(self):
        """Test creating a series manifest."""
        # Create test entries
        entries = [
            InstanceEntry(
                sop_instance_uid=f"1.2.3.{i}",
                hash_algo="SHA-256",
                scope="full-file",
                digest_hex=f"hash_{i}",
                file_size=1024,
            )
            for i in range(5)
        ]
        
        series_manifest = SeriesManifest(
            series_instance_uid="1.2.3.100",
            study_instance_uid="1.2.3.999",
            modality="CT",
            instances=entries,
        )
        
        assert series_manifest is not None
        assert series_manifest.series_instance_uid == "1.2.3.100"
        assert series_manifest.modality == "CT"
        assert len(series_manifest.instances) == 5
    
    def test_create_full_manifest(self):
        """Test creating a complete manifest."""
        manifest = Manifest(
            study_instance_uid="1.2.3.999",
            patient_id="12345678",
        )
        
        series = SeriesManifest(
            series_instance_uid="1.2.3.100",
            study_instance_uid="1.2.3.999",
            modality="CT",
        )
        
        entry = InstanceEntry(
            sop_instance_uid="1.2.3.4.5",
            hash_algo="SHA-256",
            scope="full-file",
            digest_hex="abc123",
        )
        series.add_instance(entry)
        manifest.add_series(series)
        
        assert manifest is not None
        assert manifest.study_instance_uid == "1.2.3.999"
        assert len(manifest.series) == 1
    
    def test_save_and_load_manifest(self):
        """Test saving and loading a manifest."""
        # Create manifest
        manifest = Manifest(
            study_instance_uid="1.2.3.999",
            patient_id="12345678",
        )
        
        series = SeriesManifest(
            series_instance_uid="1.2.3.100",
            study_instance_uid="1.2.3.999",
        )
        manifest.add_series(series)
        
        # Save (with HMAC signing)
        saved_path = self.service.save_manifest(manifest)
        assert Path(saved_path).exists()
        
        # Load (HMAC should be valid since we just saved it)
        loaded = self.service.load_manifest("1.2.3.999")
        
        assert loaded is not None
        assert loaded.study_instance_uid == manifest.study_instance_uid
    
    def test_verify_manifest_integrity(self):
        """Test manifest integrity verification."""
        manifest = Manifest(
            study_instance_uid="1.2.3.888",
            patient_id="12345678",
        )
        
        self.service.save_manifest(manifest)
        
        # Load and verify - should not raise exception
        loaded = self.service.load_manifest("1.2.3.888")
        assert loaded is not None
    
    def test_tampered_manifest_detected(self):
        """Test that tampered manifest is detected."""
        manifest = Manifest(
            study_instance_uid="1.2.3.777",
            patient_id="12345678",
        )
        
        manifest_path = self.service.save_manifest(manifest)
        
        # Tamper with the manifest
        with open(manifest_path, 'r') as f:
            data = json.load(f)
        
        data["patient_id"] = "TAMPERED"
        
        with open(manifest_path, 'w') as f:
            json.dump(data, f)
        
        # Loading should raise ValueError due to HMAC failure
        with pytest.raises(ValueError, match="HMAC verification failed"):
            self.service.load_manifest("1.2.3.777")
    
    def test_get_manifest_for_instance(self):
        """Test getting instance hash from manifest."""
        entry = InstanceEntry(
            sop_instance_uid="1.2.3.12345",
            hash_algo="SHA-256",
            scope="full-file",
            digest_hex="test_hash_abc123",
        )
        
        series = SeriesManifest(
            series_instance_uid="1.2.3.100",
            study_instance_uid="1.2.3.666",
            instances=[entry],
        )
        
        manifest = Manifest(
            study_instance_uid="1.2.3.666",
        )
        manifest.add_series(series)
        
        self.service.save_manifest(manifest)
        
        # Get the instance hash
        found_hash = self.service.get_instance_hash("1.2.3.666", "1.2.3.12345")
        assert found_hash is not None
        assert found_hash == "test_hash_abc123"
    
    def test_list_manifests(self):
        """Test listing all manifests."""
        # Create multiple manifests
        for i in range(3):
            manifest = Manifest(
                study_instance_uid=f"1.2.3.{i}",
            )
            self.service.save_manifest(manifest)
        
        manifests = self.service.list_manifests()
        
        assert len(manifests) >= 3


class TestInstanceEntry:
    """Tests for InstanceEntry dataclass."""
    
    def test_to_dict(self):
        """Test conversion to dictionary."""
        entry = InstanceEntry(
            sop_instance_uid="1.2.3.4",
            hash_algo="SHA-256",
            scope="full-file",
            digest_hex="abc123",
            file_size=2048,
        )
        
        d = entry.to_dict()
        
        assert d["sop_instance_uid"] == "1.2.3.4"
        assert d["digest_hex"] == "abc123"
        assert d["file_size"] == 2048


class TestSeriesManifest:
    """Tests for SeriesManifest dataclass."""
    
    def test_instance_count(self):
        """Test instance count."""
        entries = [
            InstanceEntry(
                sop_instance_uid=f"1.2.3.{i}",
                hash_algo="SHA-256",
                scope="full-file",
                digest_hex=f"hash_{i}",
            )
            for i in range(10)
        ]
        
        series = SeriesManifest(
            series_instance_uid="1.2.3.100",
            study_instance_uid="1.2.3.999",
            modality="MR",
            instances=entries,
        )
        
        assert len(series.instances) == 10


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
