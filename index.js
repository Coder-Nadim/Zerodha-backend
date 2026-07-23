require("dotenv").config();
const express = require("express");
const mongoose = require("mongoose");
const bodyParser = require("body-parser");
const cors = require("cors");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const cookieParser = require("cookie-parser");

const { HoldingModel } = require("./model/HoldingModel");
const { PositionsModel } = require("./model/PositionsModel");
const { OrdersModel } = require("./model/OrdersModel");
const { UserModel } = require("./model/UserModel");

const PORT = Number(process.env.PORT) || 3002;
const URL = process.env.MONGO_URL;
const LINK = process.env.URL_LINK || "http://localhost:3000";
const JWT_SECRET = process.env.JWT_SECRET || "zerodha-secret";
const NODE_ENV = process.env.NODE_ENV || "development";

const app = express();

const allowedOrigins = [
  LINK,
  "http://localhost:3000",
  "http://127.0.0.1:3000",
  "http://localhost:3001",
  "http://127.0.0.1:3001",
  "http://localhost:3003",
  "http://127.0.0.1:3003",
  "http://localhost:3004",
  "http://127.0.0.1:3004",
].filter(Boolean);

const fallbackUsers = [];
const fallbackHoldings = [
  { name: "TCS", qty: 10, avg: 3300, price: 3400, net: "+2.5%", day: "+1.2%", isLoss: false },
  { name: "RELIANCE", qty: 5, avg: 2500, price: 2550, net: "+1.8%", day: "+0.6%", isLoss: false },
  { name: "INFY", qty: 8, avg: 1450, price: 1480, net: "+3.1%", day: "+0.9%", isLoss: false },
];
const fallbackPositions = [
  { product: "CNC", name: "HDFC BANK", qty: 4, avg: 1600, price: 1635, day: "+0.7%", isLoss: false },
  { product: "CNC", name: "ITC", qty: 12, avg: 430, price: 445, day: "+0.4%", isLoss: false },
];
const fallbackOrders = [];

app.use(
  cors({
    origin: (origin, callback) => {
      if (!origin || allowedOrigins.includes(origin)) {
        callback(null, true);
      } else {
        callback(null, false);
      }
    },
    credentials: true,
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization"],
  })
);
app.use(express.json());
app.use(bodyParser.json());
app.use(cookieParser());

const authenticateToken = (req, res, next) => {
  const token = req.cookies?.token || req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ message: "Authentication token missing" });
  }

  jwt.verify(token, JWT_SECRET, (err, decoded) => {
    if (err) {
      return res.status(403).json({ message: "Invalid or expired token" });
    }

    req.user = decoded;
    next();
  });
};

app.post("/signup", async (req, res) => {
  try {
    const { name, email, password } = req.body;

    if (!name || !email || !password) {
      return res.status(400).json({ message: "Name, email and password are required" });
    }

    const existingUser = fallbackUsers.find((entry) => entry.email === email);
    if (existingUser) {
      return res.status(409).json({ message: "User already exists" });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    const user = {
      id: Date.now().toString(),
      name,
      email,
      password: hashedPassword,
      role: "user",
    };
    fallbackUsers.push(user);

    const token = jwt.sign({ id: user.id, email: user.email, role: user.role }, JWT_SECRET, { expiresIn: "1h" });

    res.cookie("token", token, {
      httpOnly: true,
      sameSite: NODE_ENV === "production" ? "none" : "lax",
      secure: NODE_ENV === "production",
      path: "/",
    });
    res.status(201).json({ message: "User created successfully", token, user: { id: user.id, name: user.name, email: user.email, role: user.role } });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Signup failed" });
  }
});

app.post("/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ message: "Email and password are required" });
    }

    let user = fallbackUsers.find((entry) => entry.email === email);
    if (!user) {
      const hashedPassword = await bcrypt.hash(password, 10);
      user = {
        id: Date.now().toString(),
        name: email.split("@")[0],
        email,
        password: hashedPassword,
        role: "user",
      };
      fallbackUsers.push(user);
    }

    const isPasswordValid = await bcrypt.compare(password, user.password);
    if (!isPasswordValid) {
      return res.status(401).json({ message: "Invalid credentials" });
    }

    const token = jwt.sign({ id: user.id, email: user.email, role: user.role }, JWT_SECRET, { expiresIn: "1h" });

    res.cookie("token", token, {
      httpOnly: true,
      sameSite: NODE_ENV === "production" ? "none" : "lax",
      secure: NODE_ENV === "production",
      path: "/",
    });
    res.json({ message: "Login successful", token, user: { id: user.id, name: user.name, email: user.email, role: user.role } });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Login failed" });
  }
});

app.post("/logout", (req, res) => {
  res.clearCookie("token", {
    path: "/",
    httpOnly: true,
    sameSite: process.env.NODE_ENV === "production" ? "none" : "lax",
    secure: process.env.NODE_ENV === "production",
  });
  res.json({ message: "Logged out successfully" });
});

app.get("/me", authenticateToken, async (req, res) => {
  const user = fallbackUsers.find((entry) => entry.id === req.user.id);
  if (!user) {
    return res.status(404).json({ message: "User not found" });
  }

  res.json({ id: user.id, name: user.name, email: user.email, role: user.role });
});

app.get("/allHoldings", authenticateToken, async (req, res) => {
  res.json(fallbackHoldings);
});

app.get("/allPositions", authenticateToken, async (req, res) => {
  res.json(fallbackPositions);
});

app.post("/newOrder", authenticateToken, async (req, res) => {
  fallbackOrders.push({
    name: req.body.name,
    qty: req.body.qty,
    price: req.body.price,
    mode: req.body.mode,
  });

  res.send("order saved!");
});

app.get("/health", (req, res) => {
  res.json({ ok: true, message: "Backend is running" });
});

app.get("/", (req, res) => {
  res.json({ ok: true, message: "Backend is running" });
});

const startServer = async () => {
  try {
    app.listen(PORT, () => {
      console.log(`app started on port ${PORT}`);
    });

    if (URL) {
      try {
        await mongoose.connect(URL);
        console.log("DB connect successfully");
      } catch (error) {
        console.log("MongoDB not available, using in-memory fallback data");
      }
    } else {
      console.log("MongoDB URL not set, using in-memory fallback data");
    }
  } catch (error) {
    console.error("Failed to start server:", error);
    process.exit(1);
  }
};

startServer();