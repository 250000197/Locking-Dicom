"""
Audit Repository Module
=======================

Stores and queries audit events for compliance and investigation.

Provides:
- Local SQLite storage
- Query interface for audit trails
- Report generation
"""

import logging
import sqlite3
import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional, List, Dict, Any, Union
from dataclasses import dataclass

from .atna_logger import AuditEvent, AuditEventType, EventOutcome

logger = logging.getLogger(__name__)


@dataclass
class AuditQuery:
    """Query parameters for audit search."""
    event_types: Optional[List[AuditEventType]] = None
    start_datetime: Optional[datetime] = None
    end_datetime: Optional[datetime] = None
    study_uid: Optional[str] = None
    sop_instance_uid: Optional[str] = None
    user_id: Optional[str] = None
    outcome: Optional[EventOutcome] = None
    limit: int = 100
    offset: int = 0


class AuditRepository:
    """
    Repository for storing and querying audit events.
    
    Uses SQLite for local storage with full-text search capability.
    """
    
    def __init__(
        self,
        db_path: Union[str, Path] = "./audit/audit.db",
        retention_days: int = 2555,  # ~7 years for healthcare
    ):
        """
        Initialize audit repository.
        
        Args:
            db_path: Path to SQLite database
            retention_days: How long to retain audit records
        """
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.retention_days = retention_days
        
        self._init_database()
        
        logger.info(f"AuditRepository initialized: {self.db_path}")
    
    def _init_database(self):
        """Initialize database schema."""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT UNIQUE NOT NULL,
                    event_type TEXT NOT NULL,
                    event_action TEXT NOT NULL,
                    event_outcome INTEGER NOT NULL,
                    event_datetime TEXT NOT NULL,
                    audit_source_id TEXT,
                    event_description TEXT,
                    participants_json TEXT,
                    objects_json TEXT,
                    custom_data_json TEXT,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
            """)
            
            # Create indexes
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_event_type 
                ON audit_events(event_type)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_event_datetime 
                ON audit_events(event_datetime)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_event_outcome 
                ON audit_events(event_outcome)
            """)
            
            # Create FTS table for full-text search
            conn.execute("""
                CREATE VIRTUAL TABLE IF NOT EXISTS audit_fts 
                USING fts5(
                    event_id, 
                    event_description, 
                    objects_json,
                    content=audit_events,
                    content_rowid=id
                )
            """)
            
            conn.commit()
    
    def store_event(self, event: AuditEvent) -> int:
        """
        Store an audit event.
        
        Args:
            event: AuditEvent to store
            
        Returns:
            Row ID of stored event
        """
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.execute("""
                INSERT OR REPLACE INTO audit_events (
                    event_id, event_type, event_action, event_outcome,
                    event_datetime, audit_source_id, event_description,
                    participants_json, objects_json, custom_data_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                event.event_id,
                event.event_type.value,
                event.event_action.value,
                event.event_outcome.value,
                event.event_datetime,
                event.audit_source_id,
                event.event_description,
                json.dumps([p.to_dict() for p in event.active_participants]),
                json.dumps([o.to_dict() for o in event.participant_objects]),
                json.dumps(event.custom_data) if event.custom_data else None,
            ))
            
            row_id = cursor.lastrowid
            
            # Update FTS index
            conn.execute("""
                INSERT INTO audit_fts(rowid, event_id, event_description, objects_json)
                VALUES (?, ?, ?, ?)
            """, (
                row_id,
                event.event_id,
                event.event_description or "",
                json.dumps([o.to_dict() for o in event.participant_objects]),
            ))
            
            conn.commit()
            
            logger.debug(f"Stored audit event: {event.event_id}")
            return row_id
    
    def query_events(
        self,
        query: AuditQuery,
    ) -> List[Dict[str, Any]]:
        """
        Query audit events.
        
        Args:
            query: AuditQuery with search parameters
            
        Returns:
            List of matching events as dictionaries
        """
        conditions = []
        params = []
        
        if query.event_types:
            placeholders = ','.join('?' * len(query.event_types))
            conditions.append(f"event_type IN ({placeholders})")
            params.extend([et.value for et in query.event_types])
        
        if query.start_datetime:
            conditions.append("event_datetime >= ?")
            params.append(query.start_datetime.isoformat())
        
        if query.end_datetime:
            conditions.append("event_datetime <= ?")
            params.append(query.end_datetime.isoformat())
        
        if query.outcome is not None:
            conditions.append("event_outcome = ?")
            params.append(query.outcome.value)
        
        where_clause = " AND ".join(conditions) if conditions else "1=1"
        
        sql = f"""
            SELECT * FROM audit_events
            WHERE {where_clause}
            ORDER BY event_datetime DESC
            LIMIT ? OFFSET ?
        """
        params.extend([query.limit, query.offset])
        
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.execute(sql, params)
            
            results = []
            for row in cursor:
                event_dict = dict(row)
                event_dict['participants'] = json.loads(event_dict.pop('participants_json') or '[]')
                event_dict['objects'] = json.loads(event_dict.pop('objects_json') or '[]')
                event_dict['custom_data'] = json.loads(event_dict.pop('custom_data_json') or 'null')
                results.append(event_dict)
            
            return results
    
    def search_events(
        self,
        search_text: str,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """
        Full-text search of audit events.
        
        Args:
            search_text: Text to search for
            limit: Maximum results
            
        Returns:
            List of matching events
        """
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            
            cursor = conn.execute("""
                SELECT ae.* FROM audit_events ae
                JOIN audit_fts fts ON ae.id = fts.rowid
                WHERE audit_fts MATCH ?
                ORDER BY ae.event_datetime DESC
                LIMIT ?
            """, (search_text, limit))
            
            results = []
            for row in cursor:
                event_dict = dict(row)
                event_dict['participants'] = json.loads(event_dict.pop('participants_json') or '[]')
                event_dict['objects'] = json.loads(event_dict.pop('objects_json') or '[]')
                event_dict['custom_data'] = json.loads(event_dict.pop('custom_data_json') or 'null')
                results.append(event_dict)
            
            return results
    
    def get_event_by_id(
        self,
        event_id: str,
    ) -> Optional[Dict[str, Any]]:
        """
        Get a specific event by ID.
        
        Args:
            event_id: Event ID
            
        Returns:
            Event dictionary or None
        """
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            
            cursor = conn.execute(
                "SELECT * FROM audit_events WHERE event_id = ?",
                (event_id,)
            )
            
            row = cursor.fetchone()
            if not row:
                return None
            
            event_dict = dict(row)
            event_dict['participants'] = json.loads(event_dict.pop('participants_json') or '[]')
            event_dict['objects'] = json.loads(event_dict.pop('objects_json') or '[]')
            event_dict['custom_data'] = json.loads(event_dict.pop('custom_data_json') or 'null')
            
            return event_dict
    
    def get_integrity_violations(
        self,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
    ) -> List[Dict[str, Any]]:
        """
        Get all integrity violation events.
        
        Args:
            start_date: Start of date range
            end_date: End of date range
            
        Returns:
            List of integrity violation events
        """
        return self.query_events(AuditQuery(
            event_types=[AuditEventType.INTEGRITY_VIOLATION],
            start_datetime=start_date,
            end_datetime=end_date,
            limit=1000,
        ))
    
    def get_study_audit_trail(
        self,
        study_uid: str,
    ) -> List[Dict[str, Any]]:
        """
        Get complete audit trail for a study.
        
        Args:
            study_uid: Study Instance UID
            
        Returns:
            List of events related to the study
        """
        return self.search_events(study_uid, limit=1000)
    
    def get_statistics(
        self,
        days: int = 30,
    ) -> Dict[str, Any]:
        """
        Get audit statistics for the last N days.
        
        Args:
            days: Number of days to analyze
            
        Returns:
            Statistics dictionary
        """
        start_date = (datetime.utcnow() - timedelta(days=days)).isoformat()
        
        with sqlite3.connect(self.db_path) as conn:
            # Total events
            total = conn.execute(
                "SELECT COUNT(*) FROM audit_events WHERE event_datetime >= ?",
                (start_date,)
            ).fetchone()[0]
            
            # Events by type
            by_type = {}
            cursor = conn.execute("""
                SELECT event_type, COUNT(*) 
                FROM audit_events 
                WHERE event_datetime >= ?
                GROUP BY event_type
            """, (start_date,))
            for row in cursor:
                by_type[row[0]] = row[1]
            
            # Events by outcome
            by_outcome = {}
            cursor = conn.execute("""
                SELECT event_outcome, COUNT(*) 
                FROM audit_events 
                WHERE event_datetime >= ?
                GROUP BY event_outcome
            """, (start_date,))
            for row in cursor:
                by_outcome[row[0]] = row[1]
            
            # Integrity violations
            violations = conn.execute(
                "SELECT COUNT(*) FROM audit_events WHERE event_type = ? AND event_datetime >= ?",
                (AuditEventType.INTEGRITY_VIOLATION.value, start_date)
            ).fetchone()[0]
            
            return {
                "period_days": days,
                "total_events": total,
                "events_by_type": by_type,
                "events_by_outcome": by_outcome,
                "integrity_violations": violations,
                "generated_at": datetime.utcnow().isoformat(),
            }
    
    def cleanup_old_events(
        self,
        older_than_days: Optional[int] = None,
    ) -> int:
        """
        Remove events older than retention period.
        
        Args:
            older_than_days: Days to retain (uses default if not specified)
            
        Returns:
            Number of events deleted
        """
        days = older_than_days or self.retention_days
        cutoff = (datetime.utcnow() - timedelta(days=days)).isoformat()
        
        with sqlite3.connect(self.db_path) as conn:
            # Delete from FTS first
            conn.execute("""
                DELETE FROM audit_fts 
                WHERE rowid IN (
                    SELECT id FROM audit_events WHERE event_datetime < ?
                )
            """, (cutoff,))
            
            # Delete from main table
            cursor = conn.execute(
                "DELETE FROM audit_events WHERE event_datetime < ?",
                (cutoff,)
            )
            
            deleted = cursor.rowcount
            conn.commit()
            
            logger.info(f"Cleaned up {deleted} audit events older than {days} days")
            return deleted
    
    def export_to_json(
        self,
        output_path: Union[str, Path],
        query: Optional[AuditQuery] = None,
    ) -> int:
        """
        Export audit events to JSON file.
        
        Args:
            output_path: Output file path
            query: Optional query to filter events
            
        Returns:
            Number of events exported
        """
        if query is None:
            query = AuditQuery(limit=10000)
        
        events = self.query_events(query)
        
        with open(output_path, 'w') as f:
            json.dump({
                "exported_at": datetime.utcnow().isoformat(),
                "event_count": len(events),
                "events": events,
            }, f, indent=2)
        
        logger.info(f"Exported {len(events)} audit events to {output_path}")
        return len(events)
