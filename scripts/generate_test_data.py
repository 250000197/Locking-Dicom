#!/usr/bin/env python
"""
Test Data Generator
===================

Generates synthetic DICOM files for testing the integrity system.
"""

import argparse
import logging
import sys
import os
import random
import string
from pathlib import Path
from datetime import datetime, timedelta

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

try:
    import pydicom
    from pydicom.dataset import Dataset, FileDataset, FileMetaDataset
    from pydicom.uid import generate_uid, ExplicitVRLittleEndian
    from pydicom.sequence import Sequence
except ImportError:
    print("Error: pydicom is required. Install with: pip install pydicom")
    sys.exit(1)

try:
    import numpy as np
    HAS_NUMPY = True
except ImportError:
    HAS_NUMPY = False
    print("Warning: numpy not available, using simple pixel data")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)


# DICOM UIDs
CT_SOP_CLASS = "1.2.840.10008.5.1.4.1.1.2"
MR_SOP_CLASS = "1.2.840.10008.5.1.4.1.1.4"


def generate_patient_info():
    """Generate random patient information."""
    first_names = ["John", "Jane", "Michael", "Emily", "David", "Sarah", "James", "Emma"]
    last_names = ["Smith", "Johnson", "Williams", "Brown", "Jones", "Davis", "Miller", "Wilson"]
    
    first = random.choice(first_names)
    last = random.choice(last_names)
    
    # Generate patient ID
    patient_id = "".join(random.choices(string.digits, k=8))
    
    # Generate date of birth (between 20 and 80 years ago)
    days_ago = random.randint(20 * 365, 80 * 365)
    dob = datetime.now() - timedelta(days=days_ago)
    
    return {
        "name": f"{last}^{first}",
        "id": patient_id,
        "dob": dob.strftime("%Y%m%d"),
        "sex": random.choice(["M", "F"]),
    }


def generate_pixel_data(rows: int, cols: int, modality: str) -> bytes:
    """Generate synthetic pixel data."""
    if HAS_NUMPY:
        if modality == "CT":
            # CT-like: centered around 0 HU with some variation
            pixels = np.random.randint(-100, 200, (rows, cols), dtype=np.int16)
            # Add some structure
            center_y, center_x = rows // 2, cols // 2
            radius = min(rows, cols) // 4
            for y in range(rows):
                for x in range(cols):
                    if (y - center_y) ** 2 + (x - center_x) ** 2 < radius ** 2:
                        pixels[y, x] += 300  # Body-like attenuation
        else:
            # MR-like: positive values with tissue contrast
            pixels = np.random.randint(100, 800, (rows, cols), dtype=np.int16)
        
        return pixels.tobytes()
    else:
        # Simple random bytes if numpy not available
        return bytes(random.randint(0, 255) for _ in range(rows * cols * 2))


def create_dicom_file(
    output_path: str,
    modality: str = "CT",
    patient_info: dict = None,
    study_uid: str = None,
    series_uid: str = None,
    instance_number: int = 1,
    rows: int = 256,
    cols: int = 256,
) -> str:
    """
    Create a synthetic DICOM file.
    
    Args:
        output_path: Output file path
        modality: CT or MR
        patient_info: Patient information dict
        study_uid: Study Instance UID
        series_uid: Series Instance UID
        instance_number: Instance number in series
        rows: Image rows
        cols: Image columns
        
    Returns:
        Path to created file
    """
    # Generate UIDs if not provided
    sop_instance_uid = generate_uid()
    study_uid = study_uid or generate_uid()
    series_uid = series_uid or generate_uid()
    
    # Generate patient info if not provided
    if patient_info is None:
        patient_info = generate_patient_info()
    
    # Determine SOP Class
    sop_class_uid = CT_SOP_CLASS if modality == "CT" else MR_SOP_CLASS
    
    # Create file meta
    file_meta = FileMetaDataset()
    file_meta.MediaStorageSOPClassUID = sop_class_uid
    file_meta.MediaStorageSOPInstanceUID = sop_instance_uid
    file_meta.TransferSyntaxUID = ExplicitVRLittleEndian
    file_meta.ImplementationClassUID = "1.2.3.4.5.6.7.8.9"
    file_meta.ImplementationVersionName = "DICOM_INTEGRITY_TEST"
    
    # Create dataset
    ds = FileDataset(output_path, {}, file_meta=file_meta, preamble=b"\x00" * 128)
    
    # Patient Module
    ds.PatientName = patient_info["name"]
    ds.PatientID = patient_info["id"]
    ds.PatientBirthDate = patient_info["dob"]
    ds.PatientSex = patient_info["sex"]
    
    # Study Module
    ds.StudyInstanceUID = study_uid
    ds.StudyDate = datetime.now().strftime("%Y%m%d")
    ds.StudyTime = datetime.now().strftime("%H%M%S")
    ds.StudyID = "".join(random.choices(string.digits, k=6))
    ds.AccessionNumber = "".join(random.choices(string.digits, k=8))
    ds.ReferringPhysicianName = "Referring^Doctor"
    ds.StudyDescription = f"Test {modality} Study"
    
    # Series Module
    ds.SeriesInstanceUID = series_uid
    ds.SeriesNumber = 1
    ds.Modality = modality
    ds.SeriesDescription = f"Test {modality} Series"
    
    # Equipment Module
    ds.Manufacturer = "Test Manufacturer"
    ds.InstitutionName = "Test Hospital"
    ds.StationName = "TEST_STATION"
    
    # Image Module
    ds.SOPClassUID = sop_class_uid
    ds.SOPInstanceUID = sop_instance_uid
    ds.InstanceNumber = instance_number
    ds.ImageType = ["DERIVED", "PRIMARY", "AXIAL"]
    
    ds.Rows = rows
    ds.Columns = cols
    ds.BitsAllocated = 16
    ds.BitsStored = 16
    ds.HighBit = 15
    ds.PixelRepresentation = 1  # Signed
    ds.SamplesPerPixel = 1
    ds.PhotometricInterpretation = "MONOCHROME2"
    
    # Modality-specific
    if modality == "CT":
        ds.RescaleIntercept = -1024
        ds.RescaleSlope = 1
        ds.WindowCenter = 40
        ds.WindowWidth = 400
        ds.KVP = 120
        ds.XRayTubeCurrent = 200
    else:  # MR
        ds.MagneticFieldStrength = 1.5
        ds.EchoTime = 10.0
        ds.RepetitionTime = 500.0
        ds.FlipAngle = 90.0
        ds.WindowCenter = 400
        ds.WindowWidth = 800
    
    # Generate pixel data
    ds.PixelData = generate_pixel_data(rows, cols, modality)
    
    # Save file
    ds.save_as(output_path, write_like_original=False)
    
    return output_path


def generate_study(
    output_dir: str,
    modality: str = "CT",
    num_series: int = 1,
    instances_per_series: int = 10,
    rows: int = 256,
    cols: int = 256,
) -> dict:
    """
    Generate a complete DICOM study.
    
    Args:
        output_dir: Output directory
        modality: CT or MR
        num_series: Number of series to create
        instances_per_series: Instances per series
        rows: Image rows
        cols: Image columns
        
    Returns:
        Dictionary with study information
    """
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    
    patient_info = generate_patient_info()
    study_uid = generate_uid()
    
    study_info = {
        "study_instance_uid": study_uid,
        "patient_id": patient_info["id"],
        "patient_name": patient_info["name"],
        "modality": modality,
        "series": [],
        "files": [],
    }
    
    for series_idx in range(num_series):
        series_uid = generate_uid()
        series_info = {
            "series_instance_uid": series_uid,
            "series_number": series_idx + 1,
            "instances": [],
        }
        
        # Create series directory
        series_dir = output_path / f"series_{series_idx + 1:02d}"
        series_dir.mkdir(exist_ok=True)
        
        for instance_idx in range(instances_per_series):
            instance_number = instance_idx + 1
            filename = f"{modality}_{instance_number:04d}.dcm"
            file_path = series_dir / filename
            
            create_dicom_file(
                output_path=str(file_path),
                modality=modality,
                patient_info=patient_info,
                study_uid=study_uid,
                series_uid=series_uid,
                instance_number=instance_number,
                rows=rows,
                cols=cols,
            )
            
            series_info["instances"].append(str(file_path))
            study_info["files"].append(str(file_path))
        
        study_info["series"].append(series_info)
    
    logger.info(
        f"Generated study: {modality}, "
        f"{num_series} series, "
        f"{len(study_info['files'])} total instances"
    )
    
    return study_info


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="Generate synthetic DICOM files for testing",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Generate a single CT file
  python generate_test_data.py file --output ./test.dcm --modality CT
  
  # Generate a CT study with 2 series of 20 instances each
  python generate_test_data.py study --output-dir ./test_data --modality CT --series 2 --instances 20
  
  # Generate multiple studies
  python generate_test_data.py batch --output-dir ./test_data --count 5
        """
    )
    
    subparsers = parser.add_subparsers(dest="command", help="Commands")
    
    # File command
    file_parser = subparsers.add_parser("file", help="Generate a single DICOM file")
    file_parser.add_argument("--output", required=True, help="Output file path")
    file_parser.add_argument("--modality", choices=["CT", "MR"], default="CT")
    file_parser.add_argument("--rows", type=int, default=256)
    file_parser.add_argument("--cols", type=int, default=256)
    
    # Study command
    study_parser = subparsers.add_parser("study", help="Generate a DICOM study")
    study_parser.add_argument("--output-dir", required=True, help="Output directory")
    study_parser.add_argument("--modality", choices=["CT", "MR"], default="CT")
    study_parser.add_argument("--series", type=int, default=1, help="Number of series")
    study_parser.add_argument("--instances", type=int, default=10, help="Instances per series")
    study_parser.add_argument("--rows", type=int, default=256)
    study_parser.add_argument("--cols", type=int, default=256)
    
    # Batch command
    batch_parser = subparsers.add_parser("batch", help="Generate multiple studies")
    batch_parser.add_argument("--output-dir", required=True, help="Output directory")
    batch_parser.add_argument("--count", type=int, default=5, help="Number of studies")
    batch_parser.add_argument("--modality", choices=["CT", "MR", "mixed"], default="mixed")
    
    args = parser.parse_args()
    
    if args.command == "file":
        file_path = create_dicom_file(
            output_path=args.output,
            modality=args.modality,
            rows=args.rows,
            cols=args.cols,
        )
        logger.info(f"Created: {file_path}")
        
    elif args.command == "study":
        study_info = generate_study(
            output_dir=args.output_dir,
            modality=args.modality,
            num_series=args.series,
            instances_per_series=args.instances,
            rows=args.rows,
            cols=args.cols,
        )
        logger.info(f"Study UID: {study_info['study_instance_uid']}")
        logger.info(f"Files created: {len(study_info['files'])}")
        
    elif args.command == "batch":
        modalities = ["CT", "MR"] if args.modality == "mixed" else [args.modality]
        
        for i in range(args.count):
            modality = random.choice(modalities)
            study_dir = Path(args.output_dir) / f"study_{i + 1:03d}"
            
            num_series = random.randint(1, 3)
            instances = random.randint(5, 30)
            
            study_info = generate_study(
                output_dir=str(study_dir),
                modality=modality,
                num_series=num_series,
                instances_per_series=instances,
            )
            
            logger.info(
                f"Study {i + 1}/{args.count}: "
                f"{modality}, {len(study_info['files'])} files"
            )
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
