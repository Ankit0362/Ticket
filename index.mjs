import express from "express";
import pg from "pg";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import { dirname } from "path";
import { fileURLToPath } from "url";
import cors from "cors";

const __dirname = dirname(fileURLToPath(import.meta.url));

const port = process.env.PORT || 3000;

const pool = new pg.Pool({
  host: "localhost",
  port: 5432,
  user: "postgres",
  password: "7644995305",
  database: "sql_class_2_db",
  max: 20,
});

const app = new express();
app.use(cors());
app.use(express.json());

// ================= ROOT =================
app.get("/", (req, res) => {
  res.sendFile(__dirname + "/index.html");
});

// ================= GET SEATS =================
app.get("/seats", async (req, res) => {
  try {
    const result = await pool.query("SELECT * FROM seats ORDER BY id");
    res.send(result.rows);
  } catch (err) {
    console.log(err);
    res.status(500).send({ error: "Failed to fetch seats" });
  }
});

// ================= AUTH =================

// REGISTER
app.post("/register", async (req, res) => {
  try {
    const { name, email, password } = req.body;

    // check existing user
    const existingUser = await pool.query(
      "SELECT * FROM users WHERE email = $1",
      [email],
    );

    if (existingUser.rowCount > 0) {
      return res.status(400).send({ error: "Email already registered" });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    await pool.query(
      "INSERT INTO users (name, email, password) VALUES ($1, $2, $3)",
      [name, email, hashedPassword],
    );

    res.status(201).send({ message: "User registered successfully" });
  } catch (err) {
    console.log(err);

    // unique constraint fallback
    if (err.code === "23505") {
      return res.status(400).send({ error: "Email already registered" });
    }

    res.status(500).send({ error: "Registration failed" });
  }
});

// LOGIN
app.post("/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    const result = await pool.query("SELECT * FROM users WHERE email = $1", [
      email,
    ]);

    if (result.rowCount === 0) {
      return res.status(400).send({ error: "User not found" });
    }

    const user = result.rows[0];

    const isMatch = await bcrypt.compare(password, user.password);

    if (!isMatch) {
      return res.status(400).send({ error: "Invalid password" });
    }

    const token = jwt.sign({ id: user.id, name: user.name }, "secret", {
      expiresIn: "1d",
    });

    res.send({
      message: "Login successful",
      token,
    });
  } catch (err) {
    console.log(err);
    res.status(500).send({ error: "Login failed" });
  }
});

// ================= AUTH MIDDLEWARE =================
const authMiddleware = (req, res, next) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).send({ error: "Unauthorized" });
  }

  try {
    const decoded = jwt.verify(token, "secret");
    req.user = decoded;
    next();
  } catch {
    res.status(401).send({ error: "Invalid token" });
  }
};

// ================= BOOK SEAT (PROTECTED) =================
app.put("/:id", authMiddleware, async (req, res) => {
  let conn;

  try {
    const id = req.params.id;
    const name = req.user.name;

    conn = await pool.connect();
    await conn.query("BEGIN");

    const result = await conn.query(
      "SELECT * FROM seats WHERE id = $1 AND isbooked = 0 FOR UPDATE",
      [id],
    );

    if (result.rowCount === 0) {
      await conn.query("ROLLBACK");
      conn.release();
      return res.status(400).send({ error: "Seat already booked" });
    }

    await conn.query("UPDATE seats SET isbooked = 1, name = $2 WHERE id = $1", [
      id,
      name,
    ]);

    await conn.query("COMMIT");
    conn.release();

    res.status(200).send({
      message: "Seat booked successfully",
      seatId: id,
      bookedBy: name,
    });
  } catch (ex) {
    console.log(ex);

    if (conn) {
      try {
        await conn.query("ROLLBACK");
        conn.release();
      } catch {}
    }

    res.status(500).send({ error: "Server error" });
  }
});

// ================= OPTIONAL BONUS =================
app.get("/my-bookings", authMiddleware, async (req, res) => {
  try {
    const result = await pool.query("SELECT * FROM seats WHERE name = $1", [
      req.user.name,
    ]);

    res.send(result.rows);
  } catch (err) {
    console.log(err);
    res.status(500).send({ error: "Failed to fetch bookings" });
  }
});

// ================= START SERVER =================
app.listen(port, () => console.log("Server starting on port: " + port));
