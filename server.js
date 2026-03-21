const express = require("express");
require("dotenv").config();
const cookieParser = require("cookie-parser");

const authRoutes = require("./routes/auth");

const app = express();

// Middleware
app.use(express.json());

app.use(cookieParser());

// Routes
app.use("/api/auth", authRoutes);

// Test route
app.get("/", (req, res) => {
  res.send("Server running...");
});

const PORT = process.env.PORT || 5000;

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
