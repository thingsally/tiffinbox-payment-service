"""
Payment Service - Main Application

A standalone payment service using Stripe PaymentIntents API.
NO Stripe Checkout, NO Stripe Products - just PaymentIntents.

Client Authentication:
- Requires X-Client-ID and X-API-Key headers  
- Register clients via /admin/clients endpoint
- Bootstrap: Use /admin/bootstrap for dev setup
"""
import os
import json
import logging
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Optional
from uuid import uuid4

import stripe
import httpx
from fastapi import FastAPI, HTTPException, Header, Request, Depends, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, EmailStr
from pydantic_settings import BaseSettings
from sqlalchemy import Column, String, Float, Boolean, DateTime, Text, create_engine, select
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import declarative_base

# Auth module for client authentication
from auth import (
    ServiceClient, ClientBase,
    verify_client, create_service_client,
    generate_api_key, hash_api_key,
)

# Logging setup
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


# ============================================================
# Configuration
# ============================================================

class Settings(BaseSettings):
    """Application settings from environment variables."""
    stripe_secret_key: str
    stripe_webhook_secret: str
    stripe_public_key: str
    stripe_currency: str = "eur"
    
    database_url: str = "sqlite+aiosqlite:///./payments.db"
    
    jwt_secret_key: str = "payment-service-secret"
    auth_service_url: str = "http://localhost:8003"
    tiffinbox_backend_url: str = "http://localhost:8000"
    internal_webhook_secret: str = "tiffinbox-webhook-secret"
    
    cors_origins: str = "http://localhost:3000"
    host: str = "0.0.0.0"
    port: int = 8004
    
    class Config:
        env_file = ".env"
        extra = "ignore"


settings = Settings()

# Initialize Stripe
stripe.api_key = settings.stripe_secret_key


# ============================================================
# Database
# ============================================================

Base = declarative_base()

class Payment(Base):
    """Payment record model."""
    __tablename__ = "payments"
    
    id = Column(String(36), primary_key=True, default=lambda: str(uuid4()))
    stripe_payment_intent_id = Column(String(255), unique=True, index=True)
    order_id = Column(String(36), index=True)
    user_id = Column(String(36), index=True, nullable=True)
    app = Column(String(50), default="tiffinbox")  # tiffinbox, ecom, etc.
    
    amount = Column(Float, nullable=False)
    currency = Column(String(3), default="eur")
    status = Column(String(50), default="pending")  # pending, succeeded, failed, refunded
    
    customer_email = Column(String(255), nullable=True)
    description = Column(Text, nullable=True)
    metadata_json = Column(Text, nullable=True)  # JSON string
    
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    completed_at = Column(DateTime, nullable=True)


# Async engine
engine = create_async_engine(settings.database_url, echo=False)
async_session = async_sessionmaker(engine, expire_on_commit=False)


async def get_db():
    """Dependency to get database session."""
    async with async_session() as session:
        yield session


async def init_db():
    """Initialize database tables."""
    async with engine.begin() as conn:
        # Create Payment tables
        await conn.run_sync(Base.metadata.create_all)
        # Create ServiceClient tables
        await conn.run_sync(ClientBase.metadata.create_all)


# ============================================================
# Lifespan
# ============================================================

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan handler."""
    logger.info("Starting Payment Service...")
    await init_db()
    logger.info(f"Stripe configured with key ending in ...{settings.stripe_secret_key[-8:]}")
    yield
    logger.info("Shutting down Payment Service...")


# ============================================================
# FastAPI App
# ============================================================

app = FastAPI(
    title="Payment Service",
    description="Stripe PaymentIntents API for TiffinBox and other apps",
    version="1.0.0",
    lifespan=lifespan,
)

# CORS
origins = [o.strip() for o in settings.cors_origins.split(",")]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ============================================================
# Schemas
# ============================================================

class CreatePaymentIntentRequest(BaseModel):
    """Request to create a PaymentIntent."""
    amount: int = Field(..., gt=0, description="Amount in cents (e.g., 2500 = €25.00)")
    currency: str = Field(default="eur", pattern="^[a-z]{3}$")
    order_id: str = Field(..., min_length=1)
    app: str = Field(default="tiffinbox")
    user_id: Optional[str] = None
    customer_email: Optional[str] = None
    description: Optional[str] = None
    metadata: Optional[dict] = None


class CreatePaymentIntentResponse(BaseModel):
    """Response with client_secret for Stripe Elements."""
    success: bool = True
    payment_id: str
    client_secret: str
    publishable_key: str
    amount: int
    currency: str


class PaymentStatusResponse(BaseModel):
    """Payment status response."""
    success: bool = True
    data: dict


class RefundRequest(BaseModel):
    """Refund request."""
    amount: Optional[int] = None  # Partial refund in cents, None = full refund
    reason: Optional[str] = "requested_by_customer"


# ============================================================
# API Endpoints
# ============================================================

@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {
        "status": "healthy",
        "service": "payment-service",
        "version": "1.0.0",
        "stripe_configured": bool(settings.stripe_secret_key),
    }


@app.get("/api/v1/config")
async def get_config():
    """Get Stripe publishable key for frontend."""
    return {
        "publishable_key": settings.stripe_public_key,
        "currency": settings.stripe_currency,
    }


# ============================================================
# Client Dependency
# ============================================================

async def get_authenticated_client(
    db: AsyncSession = Depends(get_db),
    x_client_id: Optional[str] = Header(None, alias="X-Client-ID"),
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
) -> Optional[ServiceClient]:
    """
    Get authenticated client if headers provided.
    Returns None if no auth headers (for public endpoints).
    """
    if not x_client_id or not x_api_key:
        return None
    return await verify_client(db, x_client_id, x_api_key, "create_payment")


async def require_authenticated_client(
    db: AsyncSession = Depends(get_db),
    x_client_id: str = Header(..., alias="X-Client-ID"),
    x_api_key: str = Header(..., alias="X-API-Key"),
) -> ServiceClient:
    """Require client authentication."""
    return await verify_client(db, x_client_id, x_api_key, "create_payment")


@app.post("/api/v1/payments/create-intent", response_model=CreatePaymentIntentResponse)
async def create_payment_intent(
    request: CreatePaymentIntentRequest,
    db: AsyncSession = Depends(get_db),
    client: Optional[ServiceClient] = Depends(get_authenticated_client),
):
    """
    Create a Stripe PaymentIntent.
    
    Returns client_secret for use with Stripe Elements on frontend.
    NO redirect to Stripe. NO Stripe products.
    
    Headers:
    - X-Client-ID: Service client ID (optional for dev, required in prod)
    - X-API-Key: Service API key (optional for dev, required in prod)
    """
    # Log client info if authenticated
    if client:
        logger.info(f"Payment request from client: {client.client_id}")
    try:
        # Build metadata
        metadata = {
            "order_id": request.order_id,
            "app": request.app,
        }
        if request.user_id:
            metadata["user_id"] = request.user_id
        if request.metadata:
            metadata.update(request.metadata)
        
        # Create PaymentIntent with Stripe
        intent = stripe.PaymentIntent.create(
            amount=request.amount,
            currency=request.currency,
            automatic_payment_methods={"enabled": True},
            metadata=metadata,
            description=request.description or f"Order {request.order_id}",
            receipt_email=request.customer_email,
        )
        
        # Save to database
        import json
        payment = Payment(
            stripe_payment_intent_id=intent.id,
            order_id=request.order_id,
            user_id=request.user_id,
            app=request.app,
            amount=request.amount / 100,  # Store in euros
            currency=request.currency,
            status="pending",
            customer_email=request.customer_email,
            description=request.description,
            metadata_json=json.dumps(metadata),
        )
        db.add(payment)
        await db.commit()
        
        logger.info(f"PaymentIntent created: {intent.id} for order {request.order_id}")
        
        return CreatePaymentIntentResponse(
            payment_id=payment.id,
            client_secret=intent.client_secret,
            publishable_key=settings.stripe_public_key,
            amount=request.amount,
            currency=request.currency,
        )
        
    except stripe.StripeError as e:
        logger.error(f"Stripe error: {e}")
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"Payment creation error: {e}")
        raise HTTPException(status_code=500, detail="Payment creation failed")


@app.get("/api/v1/payments/{payment_id}")
async def get_payment_status(
    payment_id: str,
    db: AsyncSession = Depends(get_db),
):
    """Get payment status by payment ID."""
    result = await db.execute(
        select(Payment).where(Payment.id == payment_id)
    )
    payment = result.scalar_one_or_none()
    
    if not payment:
        raise HTTPException(status_code=404, detail="Payment not found")
    
    return PaymentStatusResponse(
        data={
            "id": payment.id,
            "order_id": payment.order_id,
            "amount": payment.amount,
            "currency": payment.currency,
            "status": payment.status,
            "stripe_payment_intent_id": payment.stripe_payment_intent_id,
            "created_at": payment.created_at.isoformat(),
            "completed_at": payment.completed_at.isoformat() if payment.completed_at else None,
        }
    )


@app.get("/api/v1/payments")
async def list_payments(
    order_id: Optional[str] = None,
    user_id: Optional[str] = None,
    app: str = "tiffinbox",
    status_filter: Optional[str] = None,
    limit: int = 20,
    db: AsyncSession = Depends(get_db),
):
    """List payments with optional filters."""
    query = select(Payment).where(Payment.app == app)
    
    if order_id:
        query = query.where(Payment.order_id == order_id)
    if user_id:
        query = query.where(Payment.user_id == user_id)
    if status_filter:
        query = query.where(Payment.status == status_filter)
    
    query = query.order_by(Payment.created_at.desc()).limit(limit)
    
    result = await db.execute(query)
    payments = result.scalars().all()
    
    return {
        "success": True,
        "data": [
            {
                "id": p.id,
                "order_id": p.order_id,
                "amount": p.amount,
                "currency": p.currency,
                "status": p.status,
                "created_at": p.created_at.isoformat(),
            }
            for p in payments
        ],
    }


@app.post("/api/v1/payments/{payment_id}/refund")
async def refund_payment(
    payment_id: str,
    request: RefundRequest,
    db: AsyncSession = Depends(get_db),
):
    """Initiate a refund for a payment."""
    result = await db.execute(
        select(Payment).where(Payment.id == payment_id)
    )
    payment = result.scalar_one_or_none()
    
    if not payment:
        raise HTTPException(status_code=404, detail="Payment not found")
    
    if payment.status != "succeeded":
        raise HTTPException(status_code=400, detail="Can only refund succeeded payments")
    
    try:
        refund_params = {
            "payment_intent": payment.stripe_payment_intent_id,
            "reason": request.reason or "requested_by_customer",
        }
        if request.amount:
            refund_params["amount"] = request.amount
        
        refund = stripe.Refund.create(**refund_params)
        
        # Update payment status
        payment.status = "refunded" if not request.amount else f"partially_refunded"
        payment.updated_at = datetime.utcnow()
        await db.commit()
        
        logger.info(f"Refund created: {refund.id} for payment {payment_id}")
        
        return {
            "success": True,
            "data": {
                "refund_id": refund.id,
                "status": refund.status,
                "amount": refund.amount / 100,
            },
        }
        
    except stripe.StripeError as e:
        logger.error(f"Refund error: {e}")
        raise HTTPException(status_code=400, detail=str(e))


# ============================================================
# Webhook Handler
# ============================================================

@app.post("/api/v1/webhook")
async def stripe_webhook(
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """
    Handle Stripe webhook events.
    
    Key events:
    - payment_intent.succeeded
    - payment_intent.payment_failed
    """
    payload = await request.body()
    sig_header = request.headers.get("stripe-signature")
    
    if not sig_header:
        raise HTTPException(status_code=400, detail="Missing stripe-signature header")
    
    try:
        event = stripe.Webhook.construct_event(
            payload, sig_header, settings.stripe_webhook_secret
        )
    except stripe.SignatureVerificationError:
        logger.error("Webhook signature verification failed")
        raise HTTPException(status_code=400, detail="Invalid signature")
    
    event_type = event["type"]
    data = event["data"]["object"]
    
    logger.info(f"Webhook received: {event_type}")
    
    # ── Dispatch to handlers ──
    if event_type == "payment_intent.created":
        await handle_payment_created(data, db)
    elif event_type == "payment_intent.processing":
        await handle_payment_processing(data, db)
    elif event_type == "payment_intent.requires_action":
        await handle_payment_requires_action(data, db)
    elif event_type == "payment_intent.succeeded":
        await handle_payment_succeeded(data, db)
    elif event_type == "payment_intent.payment_failed":
        await handle_payment_failed(data, db)
    else:
        logger.info(f"Unhandled event type: {event_type}")
    
    return {"received": True}


# ============================================================
# Webhook Event Handlers
# ============================================================

async def handle_payment_created(payment_intent: dict, db: AsyncSession):
    """Handle payment_intent.created — record the initial payment intent."""
    pi_id = payment_intent["id"]
    order_id = payment_intent.get("metadata", {}).get("order_id")
    app_name = payment_intent.get("metadata", {}).get("app", "tiffinbox")
    amount = payment_intent.get("amount", 0) / 100  # cents → currency units
    currency = payment_intent.get("currency", "eur")
    customer_email = payment_intent.get("receipt_email")

    logger.info(f"Payment intent created: {pi_id} for order {order_id} ({amount} {currency})")

    # Check if record already exists (from create-intent endpoint)
    result = await db.execute(
        select(Payment).where(Payment.stripe_payment_intent_id == pi_id)
    )
    payment = result.scalar_one_or_none()

    if payment:
        # Update existing record
        payment.status = "created"
        payment.updated_at = datetime.utcnow()
        await db.commit()
        logger.info(f"Updated existing payment record for {pi_id}")
    else:
        # Create new record (in case it was created outside our API)
        import json as json_lib
        new_payment = Payment(
            stripe_payment_intent_id=pi_id,
            order_id=order_id or "unknown",
            app=app_name,
            amount=amount,
            currency=currency,
            status="created",
            customer_email=customer_email,
            metadata_json=json_lib.dumps(payment_intent.get("metadata", {})),
        )
        db.add(new_payment)
        await db.commit()
        logger.info(f"Created new payment record for {pi_id}")


async def handle_payment_processing(payment_intent: dict, db: AsyncSession):
    """Handle payment_intent.processing — payment is being processed (e.g. bank transfer)."""
    pi_id = payment_intent["id"]
    metadata = payment_intent.get("metadata", {})
    order_id = metadata.get("order_id")
    callback_path = metadata.get("callback_path")

    logger.info(f"Payment processing: {pi_id} for order {order_id}")

    result = await db.execute(
        select(Payment).where(Payment.stripe_payment_intent_id == pi_id)
    )
    payment = result.scalar_one_or_none()

    if payment:
        payment.status = "processing"
        payment.updated_at = datetime.utcnow()
        await db.commit()

    # Notify backend about processing status
    if order_id:
        await notify_order_status(order_id, pi_id, "processing", callback_path=callback_path)


async def handle_payment_requires_action(payment_intent: dict, db: AsyncSession):
    """Handle payment_intent.requires_action — customer needs to complete 3D Secure or similar."""
    pi_id = payment_intent["id"]
    order_id = payment_intent.get("metadata", {}).get("order_id")
    next_action = payment_intent.get("next_action", {})
    action_type = next_action.get("type", "unknown")

    logger.warning(f"Payment requires action: {pi_id} for order {order_id} (action: {action_type})")

    result = await db.execute(
        select(Payment).where(Payment.stripe_payment_intent_id == pi_id)
    )
    payment = result.scalar_one_or_none()

    if payment:
        payment.status = "requires_action"
        payment.updated_at = datetime.utcnow()
        await db.commit()


async def handle_payment_succeeded(payment_intent: dict, db: AsyncSession):
    """Handle payment_intent.succeeded — payment completed successfully."""
    pi_id = payment_intent["id"]
    metadata = payment_intent.get("metadata", {})
    order_id = metadata.get("order_id")
    app_name = metadata.get("app", "tiffinbox")
    callback_path = metadata.get("callback_path")
    
    logger.info(f"Payment succeeded: {pi_id} for order {order_id}")
    
    # Update local payment record
    result = await db.execute(
        select(Payment).where(Payment.stripe_payment_intent_id == pi_id)
    )
    payment = result.scalar_one_or_none()
    
    if payment:
        payment.status = "succeeded"
        payment.completed_at = datetime.utcnow()
        await db.commit()
    
    # Notify TiffinBox backend
    if order_id and app_name == "tiffinbox":
        await notify_order_paid(order_id, pi_id, callback_path=callback_path)


async def handle_payment_failed(payment_intent: dict, db: AsyncSession):
    """Handle payment_intent.payment_failed — payment attempt failed."""
    pi_id = payment_intent["id"]
    metadata = payment_intent.get("metadata", {})
    order_id = metadata.get("order_id")
    app_name = metadata.get("app", "tiffinbox")
    callback_path = metadata.get("callback_path")
    error_message = payment_intent.get("last_payment_error", {}).get("message", "Payment failed")
    
    logger.error(f"Payment failed: {pi_id} - {error_message}")
    
    # Update local payment record
    result = await db.execute(
        select(Payment).where(Payment.stripe_payment_intent_id == pi_id)
    )
    payment = result.scalar_one_or_none()
    
    if payment:
        payment.status = "failed"
        payment.updated_at = datetime.utcnow()
        await db.commit()

    # Notify TiffinBox backend about failure
    if order_id and app_name == "tiffinbox":
        await notify_order_status(order_id, pi_id, "failed", callback_path=callback_path)


# ============================================================
# Backend Notification Helpers
# ============================================================

async def notify_order_paid(order_id: str, payment_intent_id: str, callback_path: str | None = None):
    """
    Notify TiffinBox backend that order is paid.
    
    If callback_path is provided (from PaymentIntent metadata), it's used instead
    of the default /api/v1/orders/{order_id}/payment-status path.
    """
    url = (
        f"{settings.tiffinbox_backend_url}{callback_path}"
        if callback_path
        else f"{settings.tiffinbox_backend_url}/api/v1/orders/{order_id}/payment-status"
    )
    try:
        async with httpx.AsyncClient() as client:
            response = await client.patch(
                url,
                json={
                    "status": "paid",
                    "payment_intent_id": payment_intent_id,
                },
                headers={
                    "X-Webhook-Secret": settings.internal_webhook_secret,
                    "Content-Type": "application/json",
                },
                timeout=10.0,
            )
            
            if response.status_code == 200:
                logger.info(f"Order {order_id} marked as paid in TiffinBox (url={url})")
            else:
                logger.error(f"Failed to update order {order_id}: {response.status_code} - {response.text}")
                
    except Exception as e:
        logger.error(f"Error notifying TiffinBox (paid): {e}")


async def notify_order_status(order_id: str, payment_intent_id: str, status: str, callback_path: str | None = None):
    """
    Notify TiffinBox backend about a payment status change (processing, failed, etc.).
    
    If callback_path is provided (from PaymentIntent metadata), it's used instead
    of the default /api/v1/orders/{order_id}/payment-status path.
    """
    url = (
        f"{settings.tiffinbox_backend_url}{callback_path}"
        if callback_path
        else f"{settings.tiffinbox_backend_url}/api/v1/orders/{order_id}/payment-status"
    )
    try:
        async with httpx.AsyncClient() as client:
            response = await client.patch(
                url,
                json={
                    "status": status,
                    "payment_intent_id": payment_intent_id,
                },
                headers={
                    "X-Webhook-Secret": settings.internal_webhook_secret,
                    "Content-Type": "application/json",
                },
                timeout=10.0,
            )

            if response.status_code == 200:
                logger.info(f"Order {order_id} status updated to '{status}' in TiffinBox (url={url})")
            else:
                logger.error(f"Failed to update order {order_id} to '{status}': {response.status_code} - {response.text}")

    except Exception as e:
        logger.error(f"Error notifying TiffinBox ({status}): {e}")


# ============================================================
# Admin Endpoints - Client Management
# ============================================================

class CreateClientRequest(BaseModel):
    """Request to create a service client."""
    name: str = Field(..., min_length=3, max_length=100)
    app: str = Field(default="tiffinbox", description="App name: tiffinbox, ecom, mcp")
    description: Optional[str] = None
    allowed_actions: list[str] = Field(
        default=["create_payment", "get_payment"],
        description="Allowed actions: create_payment, get_payment, refund, admin, *"
    )
    contact_email: Optional[str] = None


class ClientResponse(BaseModel):
    """Response after creating client."""
    success: bool
    message: str
    client_id: Optional[str] = None
    client_name: Optional[str] = None
    api_key: Optional[str] = Field(
        default=None,
        description="Raw API key - SAVE THIS! Only shown once."
    )


@app.post(
    "/admin/bootstrap",
    response_model=ClientResponse,
    summary="Bootstrap default clients for development",
)
async def bootstrap_clients(
    db: AsyncSession = Depends(get_db),
    admin_secret: str = Header(..., alias="X-Admin-Secret"),
):
    """
    Bootstrap default service clients for development.
    
    Requires X-Admin-Secret header matching INTERNAL_WEBHOOK_SECRET.
    Creates clients for: tiffinbox-backend, ecom-backend, mcp-server
    """
    if admin_secret != settings.internal_webhook_secret:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid admin secret"
        )
    
    # Check if already bootstrapped
    result = await db.execute(
        select(ServiceClient).where(ServiceClient.client_id == "payment-tiffinbox-backend")
    )
    if result.scalar_one_or_none():
        return ClientResponse(
            success=False,
            message="Already bootstrapped. Use /admin/clients to manage.",
        )
    
    # Create default clients
    clients_created = []
    
    for name, app_name, actions in [
        ("tiffinbox-backend", "tiffinbox", ["create_payment", "get_payment", "refund"]),
        ("ecom-backend", "ecom", ["create_payment", "get_payment", "refund"]),
        ("mcp-server", "mcp", ["create_payment", "get_payment"]),
    ]:
        client, raw_key = await create_service_client(
            db=db,
            name=name,
            app=app_name,
            description=f"Default {name} client",
            allowed_actions=actions,
        )
        clients_created.append({
            "client_id": client.client_id,
            "api_key": raw_key,
        })
    
    logger.info(f"Bootstrapped {len(clients_created)} clients")
    
    return ClientResponse(
        success=True,
        message=f"Created {len(clients_created)} clients. SAVE THESE KEYS!",
        client_id=clients_created[0]["client_id"],
        api_key=json.dumps(clients_created, indent=2),
    )


@app.post(
    "/admin/clients",
    response_model=ClientResponse,
    summary="Create a new service client",
)
async def create_client(
    request: CreateClientRequest,
    db: AsyncSession = Depends(get_db),
    admin_secret: str = Header(..., alias="X-Admin-Secret"),
):
    """
    Create a new service client.
    
    Requires X-Admin-Secret header matching INTERNAL_WEBHOOK_SECRET.
    """
    if admin_secret != settings.internal_webhook_secret:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid admin secret"
        )
    
    try:
        client, raw_key = await create_service_client(
            db=db,
            name=request.name,
            app=request.app,
            description=request.description,
            contact_email=request.contact_email,
            allowed_actions=request.allowed_actions,
        )
        
        logger.info(f"Created client: {client.client_id}")
        
        return ClientResponse(
            success=True,
            message="Client created successfully",
            client_id=client.client_id,
            client_name=client.client_name,
            api_key=raw_key,
        )
    except Exception as e:
        logger.error(f"Client creation failed: {e}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        )


@app.get("/admin/clients")
async def list_clients(
    db: AsyncSession = Depends(get_db),
    admin_secret: str = Header(..., alias="X-Admin-Secret"),
):
    """List all registered clients."""
    if admin_secret != settings.internal_webhook_secret:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid admin secret"
        )
    
    result = await db.execute(select(ServiceClient).order_by(ServiceClient.created_at.desc()))
    clients = result.scalars().all()
    
    return {
        "success": True,
        "clients": [
            {
                "client_id": c.client_id,
                "client_name": c.client_name,
                "app": c.app,
                "is_active": c.is_active,
                "api_key_prefix": c.api_key_prefix,
                "allowed_actions": c.allowed_actions.split(",") if c.allowed_actions else [],
                "last_used_at": c.last_used_at.isoformat() if c.last_used_at else None,
                "created_at": c.created_at.isoformat() if c.created_at else None,
            }
            for c in clients
        ],
    }


# ============================================================
# Run with: uvicorn main:app --reload --port 8004
# ============================================================

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=settings.host, port=settings.port)
