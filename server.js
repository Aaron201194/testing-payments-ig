const crypto = require("crypto");
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const { rateLimit } = require("express-rate-limit");

const app = express();

app.use(helmet());

const allowedOrigins = (process.env.CORS_ORIGINS || "*")
  .split(",")
  .map(x => x.trim());

app.use(cors({
  origin: (origin, callback) => {
    if (
      !origin ||
      allowedOrigins.includes("*") ||
      allowedOrigins.includes(origin)
    ) {
      return callback(null, true);
    }

    callback(new Error("Origin not allowed"));
  }
}));

app.use(express.json({ limit: "20kb" }));

app.use("/api/", rateLimit({
  windowMs: 60 * 1000,
  limit: 30,
  standardHeaders: true,
  legacyHeaders: false
}));

// ================================
// CONFIGURATION
// ================================

const PORT = process.env.PORT || 10000;

const CLIENT_ID = process.env.PAYPAL_CLIENT_ID;
const CLIENT_SECRET = process.env.PAYPAL_CLIENT_SECRET;

const SANDBOX = process.env.PAYPAL_MODE !== "live";

const CURRENCY = (
  process.env.PAYPAL_CURRENCY || "USD"
).toUpperCase();

const MAX_AMOUNT = Number(
  process.env.MAX_AMOUNT || 500
);

const BASE_URL = SANDBOX
  ? "https://api-m.sandbox.paypal.com"
  : "https://api-m.paypal.com";

const RETURN_URL = process.env.RETURN_URL;
const CANCEL_URL = process.env.CANCEL_URL;

// Optional: expected merchant ID for verification.
const MERCHANT_ID = process.env.PAYPAL_MERCHANT_ID;

// ================================
// PAYPAL AUTHENTICATION
// ================================

let cachedToken = null;
let tokenExpires = 0;

async function getAccessToken() {
  if (cachedToken && Date.now() < tokenExpires) {
    return cachedToken;
  }

  const credentials = Buffer.from(
    `${CLIENT_ID}:${CLIENT_SECRET}`
  ).toString("base64");

  const response = await fetch(
    `${BASE_URL}/v1/oauth2/token`,
    {
      method: "POST",
      headers: {
        "Authorization": `Basic ${credentials}`,
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body: "grant_type=client_credentials"
    }
  );

  const data = await response.json();

  if (!response.ok) {
    console.error("PayPal authentication failed:", data);
    throw new Error("PayPal authentication failed");
  }

  cachedToken = data.access_token;

  tokenExpires = Date.now() +
    (data.expires_in - 60) * 1000;

  return cachedToken;
}

// ================================
// PAYPAL API REQUEST
// ================================

async function paypalRequest(path, method = "GET", body) {
  const token = await getAccessToken();

  const response = await fetch(
    `${BASE_URL}${path}`,
    {
      method,
      headers: {
        "Authorization": `Bearer ${token}`,
        "Content-Type": "application/json",
        "PayPal-Request-Id": crypto.randomUUID()
      },
      ...(body ? { body: JSON.stringify(body) } : {})
    }
  );

  const data = await response.json();

  if (!response.ok) {
    console.error("PayPal API error:", data);
    throw new Error(
      data.message || "PayPal request failed"
    );
  }

  return data;
}

// ================================
// HEALTH CHECK
// ================================

app.get("/", (req, res) => {
  res.json({
    name: "TurboWarp PayPal Server",
    status: "online",
    mode: SANDBOX ? "sandbox" : "live"
  });
});

app.get("/health", (req, res) => {
  res.json({ status: "ok" });
});

// ================================
// CREATE PAYMENT
// ================================

app.post("/api/create-order", async (req, res) => {
  try {
    const { name, price, currency } = req.body || {};

    const productName = String(name || "").trim();
    const amount = Number(price);
    const selectedCurrency = String(
      currency || CURRENCY
    ).toUpperCase();

    if (
      !productName ||
      productName.length > 127
    ) {
      return res.status(400).json({
        error: "Invalid product name"
      });
    }

    if (
      !Number.isFinite(amount) ||
      amount <= 0 ||
      amount > MAX_AMOUNT ||
      Math.round(amount * 100) !== amount * 100
    ) {
      return res.status(400).json({
        error: "Invalid payment amount"
      });
    }

    if (selectedCurrency !== CURRENCY) {
      return res.status(400).json({
        error: "Unsupported currency"
      });
    }

    const formattedAmount = amount.toFixed(2);

    const order = await paypalRequest(
      "/v2/checkout/orders",
      "POST",
      {
        intent: "CAPTURE",

        purchase_units: [{
          description: productName,

          amount: {
            currency_code: selectedCurrency,
            value: formattedAmount
          }
        }],

        application_context: {
          brand_name: "TurboWarp Purchase",
          landing_page: "GUEST_CHECKOUT",
          user_action: "PAY_NOW",
          shipping_preference: "NO_SHIPPING",
          return_url: RETURN_URL,
          cancel_url: CANCEL_URL
        }
      }
    );

    const approval = order.links?.find(
      link => link.rel === "approve"
    );

    if (!approval) {
      throw new Error("No checkout URL returned");
    }

    res.json({
      success: true,
      orderID: order.id,
      checkoutURL: approval.href,
      status: order.status,
      amount: formattedAmount,
      currency: selectedCurrency
    });

  } catch (error) {
    console.error(error);

    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

// ================================
// VERIFY ORDER OWNERSHIP
// ================================

async function getVerifiedOrder(orderID) {
  const order = await paypalRequest(
    `/v2/checkout/orders/${encodeURIComponent(orderID)}`
  );

  if (MERCHANT_ID) {
    const correctMerchant = order.purchase_units?.some(
      unit => unit.payee?.merchant_id === MERCHANT_ID
    );

    if (!correctMerchant) {
      throw new Error("Order recipient verification failed");
    }
  }

  return order;
}

// ================================
// CAPTURE PAYMENT
// ================================

app.post("/api/capture-order", async (req, res) => {
  try {
    const { orderID } = req.body || {};

    if (
      typeof orderID !== "string" ||
      !/^[A-Z0-9-]{1,64}$/i.test(orderID)
    ) {
      return res.status(400).json({
        error: "Invalid order ID"
      });
    }

    const order = await getVerifiedOrder(orderID);

    if (order.status === "COMPLETED") {
      return res.json({
        success: true,
        status: "COMPLETED",
        orderID: order.id,
        transactionID:
          order.purchase_units?.[0]?.payments
            ?.captures?.[0]?.id || null
      });
    }

    if (order.status !== "APPROVED") {
      return res.status(409).json({
        success: false,
        status: order.status,
        error: "Order has not been approved"
      });
    }

    const result = await paypalRequest(
      `/v2/checkout/orders/${encodeURIComponent(orderID)}/capture`,
      "POST",
      {}
    );

    const capture =
      result.purchase_units?.[0]?.payments?.captures?.[0];

    if (
      result.status !== "COMPLETED" ||
      capture?.status !== "COMPLETED"
    ) {
      return res.status(409).json({
        success: false,
        status: result.status,
        error: "Payment is not completed"
      });
    }

    res.json({
      success: true,
      status: "COMPLETED",
      orderID: result.id,
      transactionID: capture.id,
      amount: capture.amount?.value,
      currency: capture.amount?.currency_code
    });

  } catch (error) {
    console.error(error);

    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

// ================================
// CHECK PAYMENT STATUS
// ================================

app.get("/api/order/:id", async (req, res) => {
  try {
    const order = await getVerifiedOrder(req.params.id);

    const capture =
      order.purchase_units?.[0]?.payments?.captures?.[0];

    res.json({
      success: true,
      orderID: order.id,
      status: order.status,
      transactionID: capture?.id || null,
      amount: capture?.amount?.value ||
        order.purchase_units?.[0]?.amount?.value,
      currency: capture?.amount?.currency_code ||
        order.purchase_units?.[0]?.amount?.currency_code
    });

  } catch (error) {
    console.error(error);

    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

// ================================
// START SERVER
// ================================

app.listen(PORT, "0.0.0.0", () => {
  console.log(
    `TurboWarp PayPal server running on port ${PORT}`
  );

  console.log(
    `PayPal mode: ${SANDBOX ? "SANDBOX" : "LIVE"}`
  );
});
