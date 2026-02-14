# Payment Service

A standalone payment service for handling Stripe payments using **PaymentIntents API** and **Stripe Elements**.

## Architecture

This service does NOT use:
- ❌ Stripe Checkout (hosted page)
- ❌ Stripe Embedded Checkout
- ❌ Stripe Product Catalog

This service USES:
- ✅ PaymentIntents API
- ✅ Stripe Elements (Payment Element) on frontend
- ✅ Webhooks for payment confirmation

## Why This Approach?

1. **No redirect** - Checkout stays entirely in your portal
2. **No product catalog** - Products/pricing controlled by TiffinBox
3. **Full control** - Custom UX, layout, flow
4. **MCP compatible** - Can be delegated to AI agents
5. **Reusable** - Works for any app (TiffinBox, ecom, etc.)

## Setup

```bash
cd Payment_Service
python -m venv venv
.\venv\Scripts\activate  # Windows
pip install -r requirements.txt
```

## Configuration

Create `.env` file:
```env
STRIPE_SECRET_KEY=sk_test_...
STRIPE_WEBHOOK_SECRET=whsec_...
STRIPE_PUBLIC_KEY=pk_test_...
DATABASE_URL=sqlite+aiosqlite:///./payments.db
JWT_SECRET_KEY=your-jwt-secret
AUTH_SERVICE_URL=http://localhost:8003
```

## Running

```bash
uvicorn main:app --reload --port 8004
```

## Endpoints

### Health Check
```
GET /health
```

### Create Payment Intent
```
POST /api/v1/payments/create-intent
{
  "amount": 2500,           // in cents (€25.00)
  "currency": "eur",
  "order_id": "uuid-here",
  "app": "tiffinbox",
  "metadata": {}
}
```
Returns `client_secret` for Stripe Elements.

### Get Payment Status
```
GET /api/v1/payments/{payment_id}
```

### List Payments
```
GET /api/v1/payments?user_id=xxx&app=tiffinbox
```

### Webhook (Stripe)
```
POST /api/v1/webhook
```
Handles: `payment_intent.succeeded`, `payment_intent.payment_failed`

## Integration Flow

1. **Frontend** creates draft order → gets `order_id`
2. **Frontend** calls `POST /payments/create-intent` → gets `client_secret`
3. **Frontend** renders Stripe Elements with `client_secret`
4. **User** enters card details (never leaves your portal)
5. **Stripe** processes payment
6. **Webhook** receives `payment_intent.succeeded`
7. **Payment Service** updates order status in TiffinBox backend

## Port Allocation

| Service              | Port |
|---------------------|------|
| TiffinBox Frontend  | 3000 |
| TiffinBox Backend   | 8000 |
| MCP Server          | 8001 |
| Communication Svc   | 8002 |
| Auth Service        | 8003 |
| **Payment Service** | 8004 |
