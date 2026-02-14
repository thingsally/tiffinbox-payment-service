"""
Payment Service - Client Authentication Module

Provides client_id/api_key authentication for service-to-service calls.
Pattern matches Auth Service and Communication Service.
"""
import hashlib
import secrets
import logging
from datetime import datetime
from typing import Optional
from uuid import uuid4

from fastapi import Header, HTTPException, Depends, status
from sqlalchemy import Column, String, DateTime, Boolean, Text, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import declarative_base

logger = logging.getLogger(__name__)

# Use same Base as main - will be imported there
# This module defines models and auth functions

ClientBase = declarative_base()


# ============================================================
# Models
# ============================================================

class ServiceClient(ClientBase):
    """
    Registered API client for Payment Service.
    
    Clients must register (by admin) before calling Payment APIs.
    """
    __tablename__ = "service_clients"
    
    id = Column(String(36), primary_key=True, default=lambda: str(uuid4()))
    client_id = Column(String(100), unique=True, index=True, nullable=False)
    client_name = Column(String(200), nullable=False)
    app = Column(String(50), nullable=False)  # tiffinbox, ecom, mcp
    
    # API Key (hashed)
    api_key_hash = Column(String(256), nullable=False)
    api_key_prefix = Column(String(12), nullable=False)  # First 8 chars for identification
    
    # Permissions
    allowed_actions = Column(Text, default="create_payment,get_payment")  # CSV
    is_active = Column(Boolean, default=True)
    
    # Metadata
    description = Column(Text, nullable=True)
    contact_email = Column(String(255), nullable=True)
    
    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow)
    last_used_at = Column(DateTime, nullable=True)


# ============================================================
# Helper Functions
# ============================================================

def generate_api_key(prefix: str = "ps") -> str:
    """
    Generate a secure API key.
    Format: ps_live_xxxxxxxxxxxxx (32 random chars)
    """
    random_part = secrets.token_urlsafe(32)
    return f"{prefix}_live_{random_part}"


def generate_client_id(app: str, name: str) -> str:
    """
    Generate client_id from app and name.
    Format: payment-{app}-{slugified-name}
    """
    slug = name.lower().replace(" ", "-").replace("_", "-")[:20]
    return f"payment-{app}-{slug}"


def hash_api_key(api_key: str) -> str:
    """Hash an API key for storage."""
    return hashlib.sha256(api_key.encode()).hexdigest()


def verify_api_key(api_key: str, hashed: str) -> bool:
    """Verify an API key against its hash."""
    return hash_api_key(api_key) == hashed


# ============================================================
# Authentication Dependency
# ============================================================

async def verify_client(
    db: AsyncSession,
    x_client_id: Optional[str] = Header(None, alias="X-Client-ID"),
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    action: str = "create_payment",
) -> ServiceClient:
    """
    Verify client authentication via X-Client-ID and X-API-Key headers.
    
    Args:
        db: Database session
        x_client_id: Client ID header
        x_api_key: API key header
        action: Required action (create_payment, get_payment, refund, admin)
    
    Returns:
        Authenticated ServiceClient
    
    Raises:
        HTTPException: If authentication fails
    """
    if not x_client_id or not x_api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error": "missing_credentials",
                "message": "X-Client-ID and X-API-Key headers required",
            },
        )
    
    # Look up client
    result = await db.execute(
        select(ServiceClient).where(ServiceClient.client_id == x_client_id)
    )
    client = result.scalar_one_or_none()
    
    if not client:
        logger.warning(f"Client not found: {x_client_id}")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"error": "invalid_client", "message": "Client not found"},
        )
    
    if not client.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"error": "client_inactive", "message": "Client is deactivated"},
        )
    
    # Verify API key
    if not verify_api_key(x_api_key, client.api_key_hash):
        logger.warning(f"Invalid API key for client: {x_client_id}")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"error": "invalid_api_key", "message": "Invalid API key"},
        )
    
    # Check action permission
    allowed = client.allowed_actions.split(",") if client.allowed_actions else []
    if action not in allowed and "*" not in allowed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error": "action_not_allowed",
                "message": f"Action '{action}' not permitted for this client",
            },
        )
    
    # Update last used
    client.last_used_at = datetime.utcnow()
    await db.commit()
    
    return client


# ============================================================
# Client Creation (for admin use)
# ============================================================

async def create_service_client(
    db: AsyncSession,
    name: str,
    app: str,
    description: Optional[str] = None,
    contact_email: Optional[str] = None,
    allowed_actions: Optional[list[str]] = None,
) -> tuple[ServiceClient, str]:
    """
    Create a new service client.
    
    Returns:
        tuple of (ServiceClient, raw_api_key)
        NOTE: raw_api_key is only returned once!
    """
    client_id = generate_client_id(app, name)
    raw_api_key = generate_api_key()
    
    client = ServiceClient(
        client_id=client_id,
        client_name=name,
        app=app,
        api_key_hash=hash_api_key(raw_api_key),
        api_key_prefix=raw_api_key[:12],
        allowed_actions=",".join(allowed_actions or ["create_payment", "get_payment"]),
        description=description,
        contact_email=contact_email,
    )
    
    db.add(client)
    await db.commit()
    await db.refresh(client)
    
    return client, raw_api_key
