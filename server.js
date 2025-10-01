// server.js
import express from "express";
import mongoose from "mongoose";
import cors from "cors";
import dotenv from "dotenv";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import path from "path";
import { fileURLToPath } from "url";

dotenv.config();

const app = express();
app.use(cors());
app.use(express.json());

// static files (public/)
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
app.use(express.static(path.join(__dirname, "public")));

// ---------- Config ----------
const PORT = process.env.PORT || 5000;
const MONGO_URI = process.env.MONGO_URI || "";
const JWT_SECRET = process.env.JWT_SECRET || "change_this_secret";
const ADMIN_EMAIL = process.env.ADMIN_EMAIL || "admin@mastervip.com";
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "admin123"; // keep safe in prod

// ---------- MongoDB Connect ----------
mongoose
  .connect(MONGO_URI, {
    useNewUrlParser: true,
    useUnifiedTopology: true,
  })
  .then(() => console.log("MongoDB connected"))
  .catch((err) => {
    console.error("MongoDB connection error:", err.message || err);
    process.exit(1);
  });

// ---------- Schemas & Models ----------

// User schema
const UserSchema = new mongoose.Schema({
  email: { type: String, unique: true, required: true },
  password: String,
  verified: { type: Boolean, default: true }, // set true by default for quick testing
  vipLevel: { type: Number, default: 1 },
  balance: { type: Number, default: 0 }, // in USDT
  referralCode: { type: String, unique: true },
  referredBy: { type: String, default: null }, // referralCode of referrer
  createdAt: { type: Date, default: Date.now },
});
const User = mongoose.model("User", UserSchema);

// Withdrawal schema
const WithdrawalSchema = new mongoose.Schema({
  userEmail: String,
  amount: Number,
  status: { type: String, default: "Pending" }, // Pending / Approved / Rejected / Paid
  requestedAt: { type: Date, default: Date.now },
  processedAt: Date,
  adminNote: String,
});
const Withdrawal = mongoose.model("Withdrawal", WithdrawalSchema);

// Settings schema (for storing USDT address etc.)
const SettingsSchema = new mongoose.Schema({
  key: { type: String, unique: true },
  value: String,
});
const Settings = mongoose.model("Settings", SettingsSchema);

// ---------- Helpers ----------
function generateReferralCode() {
  return Math.random().toString(36).substring(2, 9); // simple code
}

function generateToken(user) {
  return jwt.sign({ id: user._id, email: user.email }, JWT_SECRET, {
    expiresIn: "30d",
  });
}

// auth middleware (for protected API endpoints)
async function authMiddleware(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth) return res.status(401).json({ message: "No token provided" });
  const parts = auth.split(" ");
  if (parts.length !== 2) return res.status(401).json({ message: "Invalid token" });
  const token = parts[1];
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await User.findById(decoded.id);
    if (!user) return res.status(401).json({ message: "User not found" });
    req.user = user;
    next();
  } catch (err) {
    return res.status(401).json({ message: "Invalid token" });
  }
}

// simple admin auth (uses env ADMIN_EMAIL & ADMIN_PASSWORD)
// returns a signed token for admin actions
app.post("/api/admin/login", (req, res) => {
  const { email, password } = req.body;
  if (email === ADMIN_EMAIL && password === ADMIN_PASSWORD) {
    const token = jwt.sign({ admin: true, email }, JWT_SECRET, { expiresIn: "7d" });
    return res.json({ message: "Admin logged in", token });
  }
  return res.status(401).json({ message: "Invalid admin credentials" });
});

function adminMiddleware(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth) return res.status(401).json({ message: "No token provided" });
  const parts = auth.split(" ");
  if (parts.length !== 2) return res.status(401).json({ message: "Invalid token" });
  const token = parts[1];
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    if (decoded.admin !== true) return res.status(403).json({ message: "Not admin" });
    next();
  } catch (err) {
    return res.status(401).json({ message: "Invalid token" });
  }
}

// ---------- Public API / Pages ------------

// Basic ping
app.get("/api/ping", (req, res) => res.json({ ok: true, time: Date.now() }));

// Serve main pages (these are in public/)
app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});
app.get("/auth", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "auth.html"));
});
app.get("/referrals", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "referrals.html"));
});
app.get("/admin", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "admin.html"));
});
app.get("/dashboard", (req, res) => {
  // dashboard can be same as index or a dedicated file if you add one
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

// ---------- Auth API (register / login) ----------
app.post("/api/register", async (req, res) => {
  try {
    const { email, password, referralCode } = req.body;
    if (!email || !password) return res.status(400).json({ message: "Email and password required" });

    const existing = await User.findOne({ email });
    if (existing) return res.status(400).json({ message: "User already exists" });

    const hashed = await bcrypt.hash(password, 10);
    let newCode = generateReferralCode();
    // ensure unique referralCode
    while (await User.findOne({ referralCode: newCode })) {
      newCode = generateReferralCode();
    }

    const user = new User({
      email,
      password: hashed,
      verified: true, // for now set verified true; for email flow later set false and send code
      referralCode: newCode,
      referredBy: referralCode || null,
    });

    await user.save();

    // If referredBy exists, we do NOT credit balance here — commission on deposit
    const token = generateToken(user);
    return res.json({ message: "Registered successfully", user: { email: user.email, vipLevel: user.vipLevel, balance: user.balance, referralCode: user.referralCode }, token });
  } catch (err) {
    console.error("Register error:", err);
    return res.status(500).json({ message: "Registration failed" });
  }
});

app.post("/api/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ message: "Email and password required" });

    const user = await User.findOne({ email });
    if (!user) return res.status(400).json({ message: "Invalid credentials" });

    const ok = await bcrypt.compare(password, user.password);
    if (!ok) return res.status(400).json({ message: "Invalid credentials" });

    if (!user.verified) return res.status(403).json({ message: "Please verify your email" });

    const token = generateToken(user);
    return res.json({ message: "Login successful", user: { email: user.email, vipLevel: user.vipLevel, balance: user.balance, referralCode: user.referralCode }, token });
  } catch (err) {
    console.error("Login error:", err);
    return res.status(500).json({ message: "Login failed" });
  }
});

// ---------- Deposit (credits user balance) ----------
// Note: in production, deposit must be confirmed by on-chain tx. Here we simulate 'user clicked paid' flow.
app.post("/api/deposit", authMiddleware, async (req, res) => {
  try {
    const { amount } = req.body;
    const user = req.user;
    if (!amount || amount <= 0) return res.status(400).json({ message: "Invalid amount" });

    // credit user
    user.balance = Number((user.balance + Number(amount)).toFixed(6));
    await user.save();

    // referral bonus: 10% of deposit to referrer, if exists
    if (user.referredBy) {
      const refUser = await User.findOne({ referralCode: user.referredBy });
      if (refUser) {
        refUser.balance = Number((refUser.balance + amount * 0.10).toFixed(6));
        await refUser.save();
      }
    }

    return res.json({ message: "Deposit credited (demo)", user: { email: user.email, balance: user.balance, vipLevel: user.vipLevel } });
  } catch (err) {
    console.error("Deposit error:", err);
    return res.status(500).json({ message: "Deposit failed" });
  }
});

// ---------- Withdraw request ----------
app.post("/api/withdraw", authMiddleware, async (req, res) => {
  try {
    const { amount } = req.body;
    const user = req.user;
    if (!amount || amount <= 0) return res.status(400).json({ message: "Invalid amount" });
    if (user.vipLevel < 2) return res.status(403).json({ message: "Withdrawals open from VIP2 and above" });
    if (user.balance < amount) return res.status(400).json({ message: "Insufficient balance" });

    // create withdrawal request
    const wd = new Withdrawal({ userEmail: user.email, amount });
    await wd.save();

    // deduct balance immediately or leave until approved? Here we reserve/deduct
    user.balance = Number((user.balance - amount).toFixed(6));
    await user.save();

    return res.json({ message: "Withdrawal request submitted. Funds will be processed by admin.", withdrawal: wd });
  } catch (err) {
    console.error("Withdraw error:", err);
    return res.status(500).json({ message: "Withdrawal failed" });
  }
});

// ---------- Admin endpoints (protected by adminMiddleware token) ----------
app.get("/api/withdrawals", adminMiddleware, async (req, res) => {
  try {
    const list = await Withdrawal.find().sort({ requestedAt: -1 }).limit(200);
    return res.json(list);
  } catch (err) {
    console.error("Get withdrawals:", err);
    return res.status(500).json({ message: "Failed to fetch withdrawals" });
  }
});

app.post("/api/withdrawals/:id/action", adminMiddleware, async (req, res) => {
  try {
    const { action } = req.body; // "approve" or "reject"
    const id = req.params.id;
    const wd = await Withdrawal.findById(id);
    if (!wd) return res.status(404).json({ message: "Withdrawal not found" });

    if (action === "approve") {
      wd.status = "Approved";
      wd.processedAt = new Date();
      // admin should send USDT manually to user's wallet; tx hash can be added here
    } else if (action === "reject") {
      wd.status = "Rejected";
      wd.processedAt = new Date();
      // refund user balance
      const user = await User.findOne({ email: wd.userEmail });
      if (user) {
        user.balance = Number((user.balance + wd.amount).toFixed(6));
        await user.save();
      }
    } else {
      return res.status(400).json({ message: "Unknown action" });
    }
    await wd.save();
    return res.json({ message: "Updated", withdrawal: wd });
  } catch (err) {
    console.error("Update withdrawal error:", err);
    return res.status(500).json({ message: "Failed to update withdrawal" });
  }
});

// ---------- USDT address (Settings) ----------
app.post("/api/usdt-address", adminMiddleware, async (req, res) => {
  try {
    const { address } = req.body;
    if (!address) return res.status(400).json({ message: "Address required" });
    const s = await Settings.findOneAndUpdate({ key: "usdtAddress" }, { value: address }, { new: true, upsert: true });
    return res.json({ message: "Saved", address: s.value });
  } catch (err) {
    console.error("Save USDT address:", err);
    return res.status(500).json({ message: "Failed to save address" });
  }
});

app.get("/api/usdt-address", async (req, res) => {
  try {
    const s = await Settings.findOne({ key: "usdtAddress" });
    const address = s ? s.value : (process.env.USDT_WALLET || "Not set");
    return res.json({ address });
  } catch (err) {
    console.error("Get USDT address:", err);
    return res.status(500).json({ message: "Failed to fetch address" });
  }
});

// ---------- Referrals data for user ----------
app.get("/api/referrals/:email", async (req, res) => {
  try {
    const email = req.params.email;
    const user = await User.findOne({ email });
    if (!user) return res.status(404).json({ message: "User not found" });
    const referredUsers = await User.find({ referredBy: user.referralCode }).select("email balance vipLevel createdAt");
    return res.json({ referralCode: user.referralCode, referredCount: referredUsers.length, referredUsers });
  } catch (err) {
    console.error("Referrals error:", err);
    return res.status(500).json({ message: "Failed to fetch referrals" });
  }
});

// ---------- Utility: promote user VIP (admin) ----------
app.post("/api/admin/promote", adminMiddleware, async (req, res) => {
  try {
    const { email, vipLevel } = req.body;
    if (!email || !vipLevel) return res.status(400).json({ message: "email and vipLevel required" });
    const user = await User.findOneAndUpdate({ email }, { vipLevel }, { new: true });
    if (!user) return res.status(404).json({ message: "User not found" });
    return res.json({ message: "Updated", user });
  } catch (err) {
    console.error("Promote error:", err);
    return res.status(500).json({ message: "Failed to promote user" });
  }
});

// ---------- Catch-all: serve static files for any other GET (single page style) ----------
app.get("*", (req, res) => {
  // if it's an api route, return 404
  if (req.path.startsWith("/api/")) {
    return res.status(404).json({ message: "API route not found" });
  }
  // otherwise serve index.html (so frontend routing works)
  return res.sendFile(path.join(__dirname, "public", "index.html"));
});

// ---------- Start server ----------
app.listen(PORT, () => {
  console.log(`🚀 Server running on http://localhost:${PORT}`);
});
