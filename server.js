require("dotenv").config();
console.log("JWT Secret:", process.env.JWTSECRET);
const marked = require("marked")
const SanitizeHTML = require('sanitize-html')
const express = require("express");
const session = require('express-session')
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const cookieParser = require("cookie-parser");
const sanitize = require("sanitize-html");
const db = require("better-sqlite3")("ourApp.db");
db.pragma("journal_mode = WAL");

// Initialize Express
const app = express();
app.set("view engine", "ejs");
app.use(express.urlencoded({ extended: false }));
app.use(express.static("public"));
app.use(cookieParser());

// Database Setup (if the table doesn't exist, create it)
db.exec(`
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS posts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        title TEXT NOT NULL,
        body TEXT NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id)
    );
`);


// Middleware to verify JWT token and set req.user
app.use((req, res, next) => {
    res.locals.errors = [];
    res.locals.user = null;

    const token = req.cookies.ourSimpleApp;

    if (token) {
        try {
            const userData = jwt.verify(token, process.env.JWTSECRET);
            req.user = userData;
            res.locals.user = userData; 
        } catch (err) {
            console.log("Invalid token:", err.message);
            req.user = null;
        }
    } else {
        req.user = null;
    }

    next();
});

// --- Public Routes ---

// Homepage - Lists all posts
app.get('/', (req, res) => {
    const posts = db.prepare("SELECT posts.*, users.username FROM posts JOIN users ON posts.user_id = users.id ORDER BY posts.created_at DESC").all();
    res.render('index', { posts, marked, SanitizeHTML });
});

// Single Post View
app.get('/post/:id', (req, res) => {
    const postStatement = db.prepare("SELECT posts.*, users.username FROM posts JOIN users ON posts.user_id = users.id WHERE posts.id = ?");
    const post = postStatement.get(req.params.id);
    if (!post) {
        return res.status(404).send('Post not found');
    }
    res.render('single-post', { post, marked, SanitizeHTML });
});

// Login Form
app.get("/login", (req, res) => {
    res.render("login", { errors: [] });
});

// Login Logic
app.post("/login", (req, res) => {
    let errors = [];

    const usernameStatement = db.prepare("SELECT * FROM users WHERE USERNAME = ?");
    const userInQuestion = usernameStatement.get(req.body.username);

    if (!userInQuestion) {
        errors.push("Invalid username or password.");
        return res.render("login", { errors });
    }

    // Compare submitted password with stored hash
    const matchOrNot = bcrypt.compareSync(req.body.password, userInQuestion.password);

    if (!matchOrNot) {
        errors.push("Invalid username or password.");
        return res.render("login", { errors });
    }

    // Sign JWT token
    const token = jwt.sign({
        exp: Math.floor(Date.now() / 1000) + 60 * 60 * 24,
        userid: userInQuestion.id,
        ourname: userInQuestion.username
    }, process.env.JWTSECRET);

    // Save token in cookie
    res.cookie("ourSimpleApp", token, {
        httpOnly: true,
        secure: false, 
        sameSite: "strict",
        maxAge: 1000 * 60 * 60 * 24 
    });

    res.redirect("/create-post");
});

// Logout
app.get("/logout", (req, res) => {
    res.clearCookie("ourSimpleApp");
    res.redirect("/");
});

// --- Authorization Middleware ---
function requireAuth(req, res, next) {
    if (!req.user) {
        return res.redirect("/login");
    }
    next();
}

// --- Authorized Routes (Author Only) ---


// Create Post Form
app.get("/create-post", requireAuth, (req, res) => {
    res.render("create-post", { errors: [], title: "", body: "" });
});

// Create Post Logic
app.post("/create-post", requireAuth, (req, res) => {
    let errors = [];

    // Basic Validation
    req.body.title = SanitizeHTML(req.body.title.trim(), {allowedTags: [], allowedAttributes: {}});
    req.body.body = SanitizeHTML(req.body.body.trim(), {allowedTags: [], allowedAttributes: {}});

    if (req.body.title.length < 5) errors.push("Title must be at least 5 characters.");
    if (req.body.title.length > 100) errors.push("Title cannot exceed 100 characters.");
    if (req.body.body.length < 10) errors.push("Body must be at least 10 characters.");
    if (req.body.body.length > 10000) errors.push("Body cannot exceed 10,000 characters.");

    if (errors.length) {
        return res.render("create-post", { errors, title: req.body.title, body: req.body.body });
    }

    // Save to DB
    const insertPost = db.prepare("INSERT INTO posts (user_id, title, body) VALUES (?, ?, ?)");
    insertPost.run(req.user.userid, req.body.title, req.body.body);

    res.redirect("/");
});

// Edit Post Form
app.get("/edit-post/:id", requireAuth, (req, res) => {
    const postStatement = db.prepare("SELECT * FROM posts WHERE id = ? AND user_id = ?");
    const post = postStatement.get(req.params.id, req.user.userid);

    if (!post) {
        return res.status(404).send('Post not found or you do not have permission to edit.');
    }

    res.render("edit-post", { errors: [], post });
});

// Edit Post Logic
app.post("/edit-post/:id", requireAuth, (req, res) => {
    let errors = [];

    // Check ownership first
    const postCheck = db.prepare("SELECT user_id FROM posts WHERE id = ?").get(req.params.id);
    if (!postCheck || postCheck.user_id !== req.user.userid) {
        return res.status(403).send('Unauthorized action.');
    }

    // Basic Validation
    req.body.title = SanitizeHTML(req.body.title.trim(), {allowedTags: [], allowedAttributes: {}});
    req.body.body = SanitizeHTML(req.body.body.trim(), {allowedTags: [], allowedAttributes: {}});

    if (req.body.title.length < 5) errors.push("Title must be at least 5 characters.");
    if (req.body.title.length > 100) errors.push("Title cannot exceed 100 characters.");
    if (req.body.body.length < 10) errors.push("Body must be at least 10 characters.");
    if (req.body.body.length > 10000) errors.push("Body cannot exceed 10,000 characters.");

    if (errors.length) {
        const post = db.prepare("SELECT * FROM posts WHERE id = ?").get(req.params.id);
        return res.render("edit-post", { errors, post });
    }

    // Update DB
    const updatePost = db.prepare("UPDATE posts SET title = ?, body = ? WHERE id = ?");
    updatePost.run(req.body.title, req.body.body, req.params.id);

    res.redirect(`/post/${req.params.id}`);
});

// Delete Post
app.post("/delete-post/:id", requireAuth, (req, res) => {
    const postCheck = db.prepare("SELECT user_id FROM posts WHERE id = ?").get(req.params.id);
    if (!postCheck || postCheck.user_id !== req.user.userid) {
        return res.status(403).send('Unauthorized action.');
    }

    db.prepare("DELETE FROM posts WHERE id = ?").run(req.params.id);
    res.redirect("/");
});

// Start the server
app.listen(3000, () => {
    console.log("Server listening on http://localhost:3000");
});
