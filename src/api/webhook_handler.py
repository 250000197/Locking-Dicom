"""
Webhook Handler Module
======================

Handles webhook notifications for integrity events.
Supports alerting on integrity violations and signature failures.
"""

import logging
import json
import hmac
import hashlib
from pathlib import Path
from typing import Optional, List, Dict, Any, Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from concurrent.futures import ThreadPoolExecutor
from queue import Queue

import requests

logger = logging.getLogger(__name__)


class AlertLevel(Enum):
    """Alert severity levels."""
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


@dataclass
class WebhookEndpoint:
    """Webhook endpoint configuration."""
    url: str
    name: str
    enabled: bool = True
    secret: Optional[str] = None  # For HMAC signature
    alert_levels: List[AlertLevel] = field(default_factory=lambda: list(AlertLevel))
    headers: Dict[str, str] = field(default_factory=dict)
    retry_count: int = 3
    timeout_seconds: int = 30


@dataclass
class WebhookPayload:
    """Webhook notification payload."""
    event_type: str
    alert_level: AlertLevel
    timestamp: datetime
    source: str
    message: str
    details: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> dict:
        return {
            "event_type": self.event_type,
            "alert_level": self.alert_level.value,
            "timestamp": self.timestamp.isoformat(),
            "source": self.source,
            "message": self.message,
            "details": self.details,
        }
    
    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)


@dataclass
class WebhookResult:
    """Result of webhook delivery."""
    endpoint_name: str
    success: bool
    status_code: Optional[int] = None
    response_body: Optional[str] = None
    error: Optional[str] = None
    attempts: int = 1
    elapsed_ms: float = 0


class WebhookHandler:
    """
    Webhook handler for integrity alerts.
    
    Sends notifications to configured endpoints when
    integrity events occur.
    """
    
    def __init__(
        self,
        endpoints: Optional[List[WebhookEndpoint]] = None,
        source_name: str = "DICOM_Integrity_Service",
        max_workers: int = 4,
        async_delivery: bool = True,
    ):
        """
        Initialize webhook handler.
        
        Args:
            endpoints: List of webhook endpoints
            source_name: Name of this service
            max_workers: Max parallel webhook deliveries
            async_delivery: Whether to deliver asynchronously
        """
        self.endpoints = endpoints or []
        self.source_name = source_name
        self.async_delivery = async_delivery
        
        self.executor = ThreadPoolExecutor(max_workers=max_workers)
        self.delivery_queue: Queue = Queue()
        
        # Statistics
        self.total_sent = 0
        self.total_success = 0
        self.total_failed = 0
        
        logger.info(
            f"WebhookHandler initialized: {len(self.endpoints)} endpoints, "
            f"async={async_delivery}"
        )
    
    def add_endpoint(self, endpoint: WebhookEndpoint) -> None:
        """Add a webhook endpoint."""
        self.endpoints.append(endpoint)
        logger.info(f"Added webhook endpoint: {endpoint.name} -> {endpoint.url}")
    
    def remove_endpoint(self, name: str) -> bool:
        """Remove a webhook endpoint by name."""
        for i, ep in enumerate(self.endpoints):
            if ep.name == name:
                del self.endpoints[i]
                logger.info(f"Removed webhook endpoint: {name}")
                return True
        return False
    
    def _compute_signature(self, payload: str, secret: str) -> str:
        """Compute HMAC signature for payload."""
        return hmac.new(
            secret.encode('utf-8'),
            payload.encode('utf-8'),
            hashlib.sha256,
        ).hexdigest()
    
    def _deliver_to_endpoint(
        self,
        endpoint: WebhookEndpoint,
        payload: WebhookPayload,
    ) -> WebhookResult:
        """Deliver webhook to a single endpoint."""
        start_time = datetime.utcnow()
        
        payload_json = payload.to_json()
        
        # Build headers
        headers = {
            "Content-Type": "application/json",
            "X-Webhook-Source": self.source_name,
            "X-Event-Type": payload.event_type,
            "X-Alert-Level": payload.alert_level.value,
            "X-Timestamp": payload.timestamp.isoformat(),
        }
        headers.update(endpoint.headers)
        
        # Add signature if secret is configured
        if endpoint.secret:
            signature = self._compute_signature(payload_json, endpoint.secret)
            headers["X-Webhook-Signature"] = f"sha256={signature}"
        
        # Retry logic
        last_error = None
        attempts = 0
        
        for attempt in range(endpoint.retry_count):
            attempts = attempt + 1
            try:
                response = requests.post(
                    endpoint.url,
                    data=payload_json,
                    headers=headers,
                    timeout=endpoint.timeout_seconds,
                )
                
                elapsed = (datetime.utcnow() - start_time).total_seconds() * 1000
                
                if response.status_code in [200, 201, 202, 204]:
                    logger.debug(f"Webhook delivered to {endpoint.name}: {response.status_code}")
                    
                    return WebhookResult(
                        endpoint_name=endpoint.name,
                        success=True,
                        status_code=response.status_code,
                        response_body=response.text[:500] if response.text else None,
                        attempts=attempts,
                        elapsed_ms=elapsed,
                    )
                else:
                    last_error = f"HTTP {response.status_code}: {response.text[:200]}"
                    logger.warning(f"Webhook failed ({endpoint.name}): {last_error}")
                    
            except requests.exceptions.Timeout:
                last_error = "Request timed out"
                logger.warning(f"Webhook timeout ({endpoint.name})")
                
            except requests.exceptions.RequestException as e:
                last_error = str(e)
                logger.warning(f"Webhook error ({endpoint.name}): {e}")
        
        elapsed = (datetime.utcnow() - start_time).total_seconds() * 1000
        
        return WebhookResult(
            endpoint_name=endpoint.name,
            success=False,
            error=last_error,
            attempts=attempts,
            elapsed_ms=elapsed,
        )
    
    def send(
        self,
        event_type: str,
        message: str,
        alert_level: AlertLevel = AlertLevel.INFO,
        details: Optional[Dict[str, Any]] = None,
    ) -> List[WebhookResult]:
        """
        Send webhook notification to all configured endpoints.
        
        Args:
            event_type: Type of event (e.g., "integrity_violation")
            message: Human-readable message
            alert_level: Severity level
            details: Additional details
            
        Returns:
            List of WebhookResult
        """
        payload = WebhookPayload(
            event_type=event_type,
            alert_level=alert_level,
            timestamp=datetime.utcnow(),
            source=self.source_name,
            message=message,
            details=details or {},
        )
        
        # Filter endpoints by alert level
        active_endpoints = [
            ep for ep in self.endpoints
            if ep.enabled and alert_level in ep.alert_levels
        ]
        
        if not active_endpoints:
            logger.debug(f"No active endpoints for {alert_level.value} alerts")
            return []
        
        self.total_sent += len(active_endpoints)
        
        if self.async_delivery:
            # Submit to executor
            futures = [
                self.executor.submit(self._deliver_to_endpoint, ep, payload)
                for ep in active_endpoints
            ]
            
            results = []
            for future in futures:
                try:
                    result = future.result(timeout=60)
                    results.append(result)
                    
                    if result.success:
                        self.total_success += 1
                    else:
                        self.total_failed += 1
                        
                except Exception as e:
                    logger.error(f"Webhook delivery error: {e}")
                    self.total_failed += 1
            
            return results
        else:
            # Synchronous delivery
            results = []
            for ep in active_endpoints:
                result = self._deliver_to_endpoint(ep, payload)
                results.append(result)
                
                if result.success:
                    self.total_success += 1
                else:
                    self.total_failed += 1
            
            return results
    
    def send_integrity_violation(
        self,
        study_uid: str,
        sop_instance_uid: str,
        expected_hash: str,
        actual_hash: str,
        file_path: Optional[str] = None,
    ) -> List[WebhookResult]:
        """Send integrity violation alert."""
        return self.send(
            event_type="integrity_violation",
            message=f"Integrity violation detected for instance {sop_instance_uid}",
            alert_level=AlertLevel.CRITICAL,
            details={
                "study_instance_uid": study_uid,
                "sop_instance_uid": sop_instance_uid,
                "expected_hash": expected_hash[:16] + "...",
                "actual_hash": actual_hash[:16] + "...",
                "file_path": file_path,
            },
        )
    
    def send_signature_failure(
        self,
        study_uid: str,
        sop_instance_uid: str,
        error: str,
        file_path: Optional[str] = None,
    ) -> List[WebhookResult]:
        """Send signature verification failure alert."""
        return self.send(
            event_type="signature_failure",
            message=f"Signature verification failed for instance {sop_instance_uid}",
            alert_level=AlertLevel.ERROR,
            details={
                "study_instance_uid": study_uid,
                "sop_instance_uid": sop_instance_uid,
                "error": error,
                "file_path": file_path,
            },
        )
    
    def send_certificate_expiry(
        self,
        certificate_subject: str,
        expiry_date: datetime,
        days_remaining: int,
    ) -> List[WebhookResult]:
        """Send certificate expiry warning."""
        level = AlertLevel.CRITICAL if days_remaining <= 7 else AlertLevel.WARNING
        
        return self.send(
            event_type="certificate_expiry",
            message=f"Certificate expiring in {days_remaining} days: {certificate_subject}",
            alert_level=level,
            details={
                "certificate_subject": certificate_subject,
                "expiry_date": expiry_date.isoformat(),
                "days_remaining": days_remaining,
            },
        )
    
    def send_transfer_complete(
        self,
        study_uid: str,
        instance_count: int,
        success_count: int,
        source_ae: str,
        dest_ae: str,
    ) -> List[WebhookResult]:
        """Send transfer completion notification."""
        all_success = success_count == instance_count
        level = AlertLevel.INFO if all_success else AlertLevel.WARNING
        
        return self.send(
            event_type="transfer_complete",
            message=f"Transfer complete: {success_count}/{instance_count} instances",
            alert_level=level,
            details={
                "study_instance_uid": study_uid,
                "instance_count": instance_count,
                "success_count": success_count,
                "failure_count": instance_count - success_count,
                "source_ae": source_ae,
                "destination_ae": dest_ae,
            },
        )
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get webhook delivery statistics."""
        return {
            "total_sent": self.total_sent,
            "total_success": self.total_success,
            "total_failed": self.total_failed,
            "success_rate": self.total_success / self.total_sent if self.total_sent > 0 else 0,
            "endpoints_configured": len(self.endpoints),
            "endpoints_enabled": sum(1 for ep in self.endpoints if ep.enabled),
        }
    
    def shutdown(self) -> None:
        """Shutdown the handler and executor."""
        self.executor.shutdown(wait=True)
        logger.info("WebhookHandler shutdown complete")


def create_slack_endpoint(
    webhook_url: str,
    channel: Optional[str] = None,
    alert_levels: Optional[List[AlertLevel]] = None,
) -> WebhookEndpoint:
    """
    Create a Slack webhook endpoint.
    
    Args:
        webhook_url: Slack webhook URL
        channel: Optional channel override
        alert_levels: Alert levels to receive
        
    Returns:
        Configured WebhookEndpoint
    """
    return WebhookEndpoint(
        url=webhook_url,
        name="slack",
        enabled=True,
        alert_levels=alert_levels or [AlertLevel.WARNING, AlertLevel.ERROR, AlertLevel.CRITICAL],
        headers={"Content-Type": "application/json"},
    )


def create_pagerduty_endpoint(
    routing_key: str,
    alert_levels: Optional[List[AlertLevel]] = None,
) -> WebhookEndpoint:
    """
    Create a PagerDuty webhook endpoint.
    
    Args:
        routing_key: PagerDuty routing key
        alert_levels: Alert levels to receive
        
    Returns:
        Configured WebhookEndpoint
    """
    return WebhookEndpoint(
        url="https://events.pagerduty.com/v2/enqueue",
        name="pagerduty",
        enabled=True,
        alert_levels=alert_levels or [AlertLevel.CRITICAL],
        headers={
            "Content-Type": "application/json",
            "X-Routing-Key": routing_key,
        },
    )
