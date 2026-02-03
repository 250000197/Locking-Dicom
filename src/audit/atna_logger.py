"""
ATNA Logger Module
==================

Implements IHE ATNA (Audit Trail and Node Authentication) profile
for healthcare audit logging.

Provides RFC-5424 syslog format audit events for:
- DICOM instance transfers
- Integrity verification
- Security events

References:
- IHE ITI Technical Framework: ATNA Profile
- RFC 5424: The Syslog Protocol
- DICOM PS3.15: Security and System Management Profiles
"""

import logging
import socket
import ssl
import json
from datetime import datetime
from enum import Enum
from typing import Optional, Dict, Any, List
from dataclasses import dataclass, field
from pathlib import Path
import uuid

logger = logging.getLogger(__name__)


class AuditEventType(Enum):
    """IHE ATNA audit event types."""
    # Application Activity
    APPLICATION_START = "110100"
    APPLICATION_STOP = "110101"
    
    # Audit Log
    AUDIT_LOG_USED = "110102"
    
    # User Authentication
    USER_AUTHENTICATION = "110114"
    
    # DICOM Instances
    DICOM_INSTANCES_TRANSFERRED = "110104"
    DICOM_INSTANCES_ACCESSED = "110103"
    DICOM_STUDY_DELETED = "110105"
    
    # Query
    QUERY = "110112"
    
    # Security Alert
    SECURITY_ALERT = "110113"
    NODE_AUTHENTICATION = "110107"
    
    # Import/Export
    EXPORT = "110106"
    IMPORT = "110107"
    
    # Custom integrity events
    INTEGRITY_CHECK = "INTEGRITY_CHECK"
    INTEGRITY_VIOLATION = "INTEGRITY_VIOLATION"
    SIGNATURE_CREATED = "SIGNATURE_CREATED"
    SIGNATURE_VERIFIED = "SIGNATURE_VERIFIED"
    MANIFEST_CREATED = "MANIFEST_CREATED"
    MANIFEST_ACCESSED = "MANIFEST_ACCESSED"


class EventOutcome(Enum):
    """Event outcome indicators."""
    SUCCESS = 0
    MINOR_FAILURE = 4
    SERIOUS_FAILURE = 8
    MAJOR_FAILURE = 12


class EventActionCode(Enum):
    """Event action codes."""
    CREATE = "C"
    READ = "R"
    UPDATE = "U"
    DELETE = "D"
    EXECUTE = "E"


@dataclass
class ActiveParticipant:
    """Represents an active participant in an audit event."""
    user_id: str
    user_name: Optional[str] = None
    user_is_requestor: bool = True
    network_access_point_type: int = 2  # 1=Machine Name, 2=IP Address
    network_access_point_id: Optional[str] = None
    role_id_code: Optional[str] = None
    
    def to_dict(self) -> dict:
        return {
            "user_id": self.user_id,
            "user_name": self.user_name,
            "user_is_requestor": self.user_is_requestor,
            "network_access_point_type": self.network_access_point_type,
            "network_access_point_id": self.network_access_point_id,
            "role_id_code": self.role_id_code,
        }


@dataclass
class ParticipantObject:
    """Represents a participant object (e.g., DICOM study, patient)."""
    object_id: str
    object_type_code: int  # 1=Person, 2=System Object, 3=Organization, 4=Other
    object_id_type_code: str
    object_name: Optional[str] = None
    object_sensitivity: Optional[str] = None
    object_detail: Optional[Dict[str, str]] = None
    
    def to_dict(self) -> dict:
        return {
            "object_id": self.object_id,
            "object_type_code": self.object_type_code,
            "object_id_type_code": self.object_id_type_code,
            "object_name": self.object_name,
            "object_sensitivity": self.object_sensitivity,
            "object_detail": self.object_detail,
        }


@dataclass
class AuditEvent:
    """
    Represents an IHE ATNA audit event.
    
    Following the IHE ATNA profile structure with:
    - Event identification
    - Active participants
    - Audit source
    - Participant objects
    """
    event_type: AuditEventType
    event_action: EventActionCode
    event_outcome: EventOutcome
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    event_datetime: str = field(default_factory=lambda: datetime.utcnow().isoformat() + "Z")
    
    # Audit source
    audit_source_id: str = "DICOM_INTEGRITY_SYSTEM"
    audit_source_type: int = 4  # 4 = Application Server
    
    # Participants
    active_participants: List[ActiveParticipant] = field(default_factory=list)
    participant_objects: List[ParticipantObject] = field(default_factory=list)
    
    # Additional details
    event_description: Optional[str] = None
    custom_data: Optional[Dict[str, Any]] = None
    
    def to_dict(self) -> dict:
        return {
            "event_id": self.event_id,
            "event_type": self.event_type.value,
            "event_action": self.event_action.value,
            "event_outcome": self.event_outcome.value,
            "event_datetime": self.event_datetime,
            "audit_source_id": self.audit_source_id,
            "audit_source_type": self.audit_source_type,
            "active_participants": [p.to_dict() for p in self.active_participants],
            "participant_objects": [o.to_dict() for o in self.participant_objects],
            "event_description": self.event_description,
            "custom_data": self.custom_data,
        }
    
    def to_rfc5424(self) -> str:
        """
        Format as RFC 5424 syslog message.
        
        Format: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD MSG
        """
        # Priority: facility * 8 + severity
        # Using LOCAL0 (16) and INFO (6)
        pri = 16 * 8 + 6
        
        version = 1
        timestamp = self.event_datetime
        hostname = socket.gethostname()
        app_name = "DICOM_INTEGRITY"
        proc_id = "-"
        msg_id = self.event_type.value
        
        # Structured Data
        sd = f'[dicom-integrity@12345 eventID="{self.event_id}" eventType="{self.event_type.value}" outcome="{self.event_outcome.value}"]'
        
        # Message
        msg = json.dumps(self.to_dict())
        
        return f"<{pri}>{version} {timestamp} {hostname} {app_name} {proc_id} {msg_id} {sd} {msg}"


class ATNALogger:
    """
    IHE ATNA compliant audit logger.
    
    Supports:
    - RFC 5424 syslog format
    - TLS-secured transport
    - Local file backup
    - Structured audit events
    """
    
    def __init__(
        self,
        syslog_host: Optional[str] = None,
        syslog_port: int = 6514,
        use_tls: bool = True,
        audit_source_id: str = "DICOM_INTEGRITY_SYSTEM",
        local_log_path: Optional[Path] = None,
        tls_cert_path: Optional[str] = None,
        tls_key_path: Optional[str] = None,
    ):
        """
        Initialize ATNA logger.
        
        Args:
            syslog_host: Syslog server hostname
            syslog_port: Syslog server port (default 6514 for TLS)
            use_tls: Use TLS for syslog transport
            audit_source_id: Identifier for this audit source
            local_log_path: Path for local audit log backup
            tls_cert_path: Path to TLS client certificate
            tls_key_path: Path to TLS client key
        """
        self.syslog_host = syslog_host
        self.syslog_port = syslog_port
        self.use_tls = use_tls
        self.audit_source_id = audit_source_id
        self.local_log_path = Path(local_log_path) if local_log_path else None
        self.tls_cert_path = tls_cert_path
        self.tls_key_path = tls_key_path
        
        self._socket = None
        
        # Create local log directory if needed
        if self.local_log_path:
            self.local_log_path.parent.mkdir(parents=True, exist_ok=True)
        
        logger.info(
            f"ATNALogger initialized: source={audit_source_id}, "
            f"syslog={syslog_host}:{syslog_port if syslog_host else 'disabled'}"
        )
    
    def _get_socket(self):
        """Get or create syslog socket."""
        if not self.syslog_host:
            return None
        
        if self._socket is None:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            
            if self.use_tls:
                context = ssl.create_default_context()
                if self.tls_cert_path and self.tls_key_path:
                    context.load_cert_chain(self.tls_cert_path, self.tls_key_path)
                sock = context.wrap_socket(sock, server_hostname=self.syslog_host)
            
            sock.connect((self.syslog_host, self.syslog_port))
            self._socket = sock
        
        return self._socket
    
    def _write_to_local(self, event: AuditEvent):
        """Write event to local log file."""
        if not self.local_log_path:
            return
        
        with open(self.local_log_path, 'a') as f:
            f.write(event.to_rfc5424() + "\n")
    
    def _send_to_syslog(self, event: AuditEvent):
        """Send event to syslog server."""
        if not self.syslog_host:
            return
        
        try:
            sock = self._get_socket()
            if sock:
                message = event.to_rfc5424().encode('utf-8')
                sock.send(message + b'\n')
        except Exception as e:
            logger.error(f"Failed to send to syslog: {e}")
            self._socket = None  # Reset socket for reconnection
    
    def log_event(self, event: AuditEvent):
        """
        Log an audit event.
        
        Args:
            event: AuditEvent to log
        """
        # Set audit source
        event.audit_source_id = self.audit_source_id
        
        # Write to local log
        self._write_to_local(event)
        
        # Send to syslog
        self._send_to_syslog(event)
        
        logger.debug(f"Logged audit event: {event.event_type.value}")
    
    def log_dicom_transfer(
        self,
        study_uid: str,
        sop_instance_uid: str,
        source_ae: str,
        dest_ae: str,
        patient_id: Optional[str] = None,
        success: bool = True,
        user_id: Optional[str] = None,
    ):
        """
        Log DICOM instance transfer event.
        
        Args:
            study_uid: Study Instance UID
            sop_instance_uid: SOP Instance UID
            source_ae: Source AE Title
            dest_ae: Destination AE Title
            patient_id: Patient ID
            success: Whether transfer was successful
            user_id: User ID if applicable
        """
        # Create participant objects
        objects = [
            ParticipantObject(
                object_id=study_uid,
                object_type_code=2,  # System Object
                object_id_type_code="110180",  # Study Instance UID
                object_name=f"Study: {study_uid[:20]}...",
                object_detail={"SOPInstanceUID": sop_instance_uid},
            ),
        ]
        
        if patient_id:
            objects.append(ParticipantObject(
                object_id=patient_id,
                object_type_code=1,  # Person
                object_id_type_code="2",  # Patient Number
            ))
        
        # Create active participants
        participants = [
            ActiveParticipant(
                user_id=source_ae,
                user_name=f"Source: {source_ae}",
                user_is_requestor=True,
                role_id_code="110153",  # Source Role
            ),
            ActiveParticipant(
                user_id=dest_ae,
                user_name=f"Destination: {dest_ae}",
                user_is_requestor=False,
                role_id_code="110152",  # Destination Role
            ),
        ]
        
        if user_id:
            participants.append(ActiveParticipant(
                user_id=user_id,
                user_is_requestor=True,
            ))
        
        event = AuditEvent(
            event_type=AuditEventType.DICOM_INSTANCES_TRANSFERRED,
            event_action=EventActionCode.CREATE,
            event_outcome=EventOutcome.SUCCESS if success else EventOutcome.MINOR_FAILURE,
            active_participants=participants,
            participant_objects=objects,
            event_description=f"DICOM instance transferred from {source_ae} to {dest_ae}",
        )
        
        self.log_event(event)
    
    def log_integrity_check(
        self,
        study_uid: str,
        sop_instance_uid: str,
        hash_verified: bool,
        expected_hash: Optional[str] = None,
        computed_hash: Optional[str] = None,
        user_id: Optional[str] = None,
    ):
        """
        Log integrity verification event.
        
        Args:
            study_uid: Study Instance UID
            sop_instance_uid: SOP Instance UID
            hash_verified: Whether hash verification passed
            expected_hash: Expected hash value
            computed_hash: Computed hash value
            user_id: User ID if applicable
        """
        objects = [
            ParticipantObject(
                object_id=sop_instance_uid,
                object_type_code=2,
                object_id_type_code="110180",
                object_name=f"DICOM Instance",
                object_detail={
                    "StudyInstanceUID": study_uid,
                    "HashVerified": str(hash_verified),
                    "ExpectedHash": expected_hash[:16] + "..." if expected_hash else None,
                    "ComputedHash": computed_hash[:16] + "..." if computed_hash else None,
                },
            ),
        ]
        
        participants = []
        if user_id:
            participants.append(ActiveParticipant(user_id=user_id))
        
        event = AuditEvent(
            event_type=AuditEventType.INTEGRITY_CHECK,
            event_action=EventActionCode.READ,
            event_outcome=EventOutcome.SUCCESS if hash_verified else EventOutcome.MINOR_FAILURE,
            active_participants=participants,
            participant_objects=objects,
            event_description=f"Integrity check {'passed' if hash_verified else 'FAILED'} for {sop_instance_uid[:20]}...",
        )
        
        self.log_event(event)
        
        # Log security alert if verification failed
        if not hash_verified:
            self.log_integrity_violation(
                sop_instance_uid=sop_instance_uid,
                file_path="",
                expected_hash=expected_hash or "",
                computed_hash=computed_hash or "",
            )
    
    def log_integrity_violation(
        self,
        sop_instance_uid: str,
        file_path: str,
        expected_hash: str,
        computed_hash: str,
    ):
        """
        Log integrity violation (security alert).
        
        Args:
            sop_instance_uid: SOP Instance UID
            file_path: Path to file
            expected_hash: Expected hash
            computed_hash: Computed hash
        """
        objects = [
            ParticipantObject(
                object_id=sop_instance_uid,
                object_type_code=2,
                object_id_type_code="110180",
                object_name="Tampered DICOM Instance",
                object_detail={
                    "FilePath": file_path,
                    "ExpectedHash": expected_hash[:32] + "...",
                    "ComputedHash": computed_hash[:32] + "...",
                    "Violation": "HASH_MISMATCH",
                },
            ),
        ]
        
        event = AuditEvent(
            event_type=AuditEventType.INTEGRITY_VIOLATION,
            event_action=EventActionCode.READ,
            event_outcome=EventOutcome.SERIOUS_FAILURE,
            participant_objects=objects,
            event_description=f"INTEGRITY VIOLATION: Hash mismatch detected for {sop_instance_uid}",
            custom_data={
                "alert_type": "INTEGRITY_VIOLATION",
                "severity": "HIGH",
                "action_required": "INVESTIGATION",
            },
        )
        
        self.log_event(event)
        logger.warning(f"INTEGRITY VIOLATION logged: {sop_instance_uid}")
    
    def log_signature_operation(
        self,
        operation: str,  # "created" or "verified"
        sop_instance_uid: str,
        signer_subject: Optional[str] = None,
        signature_valid: Optional[bool] = None,
    ):
        """
        Log digital signature operation.
        
        Args:
            operation: "created" or "verified"
            sop_instance_uid: SOP Instance UID
            signer_subject: Certificate subject
            signature_valid: Whether signature is valid (for verification)
        """
        if operation == "created":
            event_type = AuditEventType.SIGNATURE_CREATED
            action = EventActionCode.CREATE
            outcome = EventOutcome.SUCCESS
        else:
            event_type = AuditEventType.SIGNATURE_VERIFIED
            action = EventActionCode.READ
            outcome = EventOutcome.SUCCESS if signature_valid else EventOutcome.MINOR_FAILURE
        
        objects = [
            ParticipantObject(
                object_id=sop_instance_uid,
                object_type_code=2,
                object_id_type_code="110180",
                object_detail={
                    "SignerSubject": signer_subject,
                    "SignatureValid": str(signature_valid) if signature_valid is not None else None,
                },
            ),
        ]
        
        event = AuditEvent(
            event_type=event_type,
            event_action=action,
            event_outcome=outcome,
            participant_objects=objects,
            event_description=f"Digital signature {operation}: {sop_instance_uid[:20]}...",
        )
        
        self.log_event(event)
    
    def log_integrity_operation(
        self,
        operation: str,
        study_count: int,
        instance_count: int,
        success: bool,
    ):
        """
        Log batch integrity operation.
        
        Args:
            operation: Operation name
            study_count: Number of studies
            instance_count: Number of instances
            success: Whether operation succeeded
        """
        event = AuditEvent(
            event_type=AuditEventType.INTEGRITY_CHECK,
            event_action=EventActionCode.EXECUTE,
            event_outcome=EventOutcome.SUCCESS if success else EventOutcome.MINOR_FAILURE,
            event_description=f"{operation}: {study_count} studies, {instance_count} instances",
            custom_data={
                "operation": operation,
                "study_count": study_count,
                "instance_count": instance_count,
                "success": success,
            },
        )
        
        self.log_event(event)
    
    def close(self):
        """Close syslog connection."""
        if self._socket:
            try:
                self._socket.close()
            except:
                pass
            self._socket = None
