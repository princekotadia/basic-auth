const express = require("express");
const bcrypt = require("bcrypt");
const pool = require("../db");
const jwt = require('jsonwebtoken')

const authMiddleware = require('../middleware/auth')


const router = express.Router();

router.post("/register", async (req, res) => {
  try {
    const {username, email, password } = req.body;

    // Basic validation
    if (!username || !email || !password) {
      return res.status(400).json({
        message: "Username, email and password are required",
      });
    }

    if (password.length < 6) {
      return res.status(400).json({
        message: "Password must be at least 6 characters",
      });
    }

    const existingUser = await pool.query(
      "SELECT id FROM users WHERE email = $1",
      [email]
    );

    if (existingUser.rows.length > 0) {
      return res.status(409).json({
        message: "User already exists",
      });
    }

    // Hash password
    const saltRounds = 10;
    const passwordHash = await bcrypt.hash(password, saltRounds);

    // Insert new user
    const newUser = await pool.query(
      `INSERT INTO users (username, email, password_hash, created_at)
       VALUES ($1, $2, $3, NOW())
       RETURNING id, email`,
      [username, email, passwordHash]
    );

    return res.status(201).json({
      message: "User created successfully",
      user: newUser.rows[0],
    });

  } catch (error) {
    console.error(error);
    return res.status(500).json({
      message: "Internal server error",
    });
  }
});

router.post("/login", async (req, res) => {
  try {
    // 1️⃣ Extract email + password from req.body
    const email = req.body.email;
    const pwd = req.body.password;

    // 2️⃣ Validate input
    if(!email || !pwd || typeof email != 'string' || typeof pwd != "string"){
        return res.status(400).json({
          message: "Enter valid email and password"
        })
    }
    else if(!email.includes('@')){
        return res.status(400).json({
          message: "Enter valid email and password"
        })
    }

    // 3️⃣ Query database to find user by email
    const user = await pool.query(`SELECT * FROM users WHERE email = $1`, [email])

    // 4️⃣ If user not found → return 401
    if(user.rows.length === 0){
      return res.status(401).send("user not found")
    }

    const dbUser = user.rows[0];

    // 5️⃣ Compare password using bcrypt
    // const Hashpwd = bcrypt.hash(pwd, 10)

    // const match = pool.query(`SELECT * FROM users WHERE email = $1`, [email])
    const pwdMatch = await bcrypt.compare(pwd, dbUser.password_hash)
    console.log( "this is pwd match result " + pwdMatch)

    // 6️⃣ If password mismatch → return 401
    if(!pwdMatch){
      return res.status(401).send('Wrong password')
    }

    const token = jwt.sign(
      {id: dbUser.id},
      process.env.JWT_SECRET,
      {expiresIn: '10s'}
    )

    // 7️⃣ If success → return user data (no password_hash)
    // const userBack = pool.query(`SELECT * FROM users WHERE email = $1`, [email])

    res.status(200).json({
      message : "Login successful",
      "token": token,
      user : {
        id : dbUser.id,
        username : dbUser.username,
        email: dbUser.email
      }
    })

  } catch (error) {
    // 8️⃣ Handle server error
    console.error(error)
    res.status(500).json({
      message: "internal server error"
    })
  }
});

router.get("/profile", authMiddleware, async(req,res) => {
  try {
    const userId = req.user.id;
    const user = await pool.query(`SELECT * FROM users WHERE id = $1`, [userId])
    if(user.rows.length == 0){
      return res.status(404).json({
        message: "user not found"
      })
    }

    const dbUser = user.rows[0];

    return res.status(200).json({
      user: {
        id: dbUser.id,
        username: dbUser.username,
        email : dbUser.email
      }
    })
  }
  catch (error){
    res.status(500).json({
      message: "internal server error"
    })
  }
})

module.exports = router;
