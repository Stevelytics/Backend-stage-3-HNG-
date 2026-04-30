require('dotenv').config(); // This MUST be the very first line!
const express = require('express');
const cors = require('cors');
const axios = require('axios'); 
const sqlite3 = require('sqlite3').verbose();
const { uuidv7 } = require('uuidv7'); 
const jwt = require('jsonwebtoken'); // Our new security package

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());

const db = new sqlite3.Database('./profiles.db');

// --- DATABASE HELPERS ---
const dbAll = (query, params) => new Promise((resolve, reject) => {
    db.all(query, params, (err, rows) => err ? reject(err) : resolve(rows));
});
const dbGet = (query, params) => new Promise((resolve, reject) => {
    db.get(query, params, (err, row) => err ? reject(err) : resolve(row));
});
const dbRun = (query, params) => new Promise((resolve, reject) => {
    db.run(query, params, function(err) { err ? reject(err) : resolve(this) });
});


// ==========================================
// STAGE 3: AUTHENTICATION ENDPOINTS
// ==========================================

// 1. Send the user to GitHub to login
app.get('/auth/github', (req, res) => {
    const githubAuthUrl = `https://github.com/login/oauth/authorize?client_id=${process.env.GITHUB_CLIENT_ID}&scope=read:user,user:email`;
    res.redirect(githubAuthUrl);
});

// 2. GitHub sends them back here with a secret code
app.get('/auth/github/callback', async (req, res) => {
    const { code } = req.query;

    if (!code) {
        return res.status(400).json({ status: "error", message: "No authorization code provided" });
    }

    try {
        // Step A: Exchange the code for a GitHub Access Token
        const tokenResponse = await axios.post(
            'https://github.com/login/oauth/access_token',
            {
                client_id: process.env.GITHUB_CLIENT_ID,
                client_secret: process.env.GITHUB_CLIENT_SECRET,
                code: code
            },
            { headers: { accept: 'application/json' } }
        );

        const githubAccessToken = tokenResponse.data.access_token;
        if (!githubAccessToken) {
            return res.status(401).json({ status: "error", message: "Failed to obtain GitHub access token" });
        }

        // Step B: Get the user's GitHub profile
        const userResponse = await axios.get('https://api.github.com/user', {
            headers: { Authorization: `Bearer ${githubAccessToken}` }
        });
        const githubUser = userResponse.data;

        // Step C: Get the user's email (GitHub sometimes hides this)
        const emailResponse = await axios.get('https://api.github.com/user/emails', {
            headers: { Authorization: `Bearer ${githubAccessToken}` }
        });
        const primaryEmailObj = emailResponse.data.find(email => email.primary) || emailResponse.data[0];
        const email = primaryEmailObj ? primaryEmailObj.email : null;

        // Step D: Save or Update the User in our Database
        const existingUser = await dbGet(`SELECT * FROM users WHERE github_id = ?`, [String(githubUser.id)]);
        const now = new Date().toISOString();
        let userId;
        
        // 👑 THE UPGRADE: If the GitHub user is you, make them an admin!
        let role = githubUser.login === 'Stevelytics' ? 'admin' : 'analyst'; 

        if (existingUser) {
            userId = existingUser.id;
            // We added 'role = ?' here so it updates your existing DB row to admin
            await dbRun(`UPDATE users SET last_login_at = ?, username = ?, avatar_url = ?, role = ? WHERE id = ?`, 
                [now, githubUser.login, githubUser.avatar_url, role, userId]);
        } else {
            userId = uuidv7();
            await dbRun(
                `INSERT INTO users (id, github_id, username, email, avatar_url, role, is_active, last_login_at, created_at) 
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
                [userId, String(githubUser.id), githubUser.login, email, githubUser.avatar_url, role, 1, now, now]
            );
        }

        // Step E: Create the Insighta Labs Security Tokens (JWT)
        const accessToken = jwt.sign(
            { id: userId, role: role }, 
            process.env.JWT_ACCESS_SECRET, 
            { expiresIn: '3m' } // 3 minutes per TRD
        );

        const refreshToken = jwt.sign(
            { id: userId }, 
            process.env.JWT_REFRESH_SECRET, 
            { expiresIn: '5m' } // 5 minutes per TRD
        );

        // Save refresh token to database
        await dbRun(`INSERT INTO refresh_tokens (token, user_id, expires_at) VALUES (?, ?, datetime('now', '+5 minutes'))`, 
            [refreshToken, userId]);

        // Step F: Give the user their keys!
        return res.status(200).json({
            status: "success",
            message: `Welcome to Insighta Labs+, ${githubUser.login}!`,
            access_token: accessToken,
            refresh_token: refreshToken,
            user: {
                id: userId,
                username: githubUser.login,
                role: role
            }
        });

    } catch (error) {
        console.error("GitHub Auth Error:", error.response?.data || error.message);
        return res.status(500).json({ status: "error", message: "Authentication failed" });
    }
});

// 3. Refresh Token Endpoint (Issues a fresh pair of tokens)
app.post('/auth/refresh', async (req, res) => {
    const { refresh_token } = req.body;
    if (!refresh_token) return res.status(400).json({ status: "error", message: "Refresh token required" });

    try {
        // Step A: Check if the token is valid in our database
        const dbToken = await dbGet(`SELECT * FROM refresh_tokens WHERE token = ?`, [refresh_token]);
        if (!dbToken) return res.status(403).json({ status: "error", message: "Invalid refresh token" });

        // Step B: Verify the JWT signature hasn't expired
        jwt.verify(refresh_token, process.env.JWT_REFRESH_SECRET, async (err, decoded) => {
            if (err) {
                // If expired, delete it from the DB
                await dbRun(`DELETE FROM refresh_tokens WHERE token = ?`, [refresh_token]);
                return res.status(403).json({ status: "error", message: "Expired refresh token" });
            }

            // Step C: Fetch the user's current role
            const user = await dbGet(`SELECT role FROM users WHERE id = ?`, [decoded.id]);
            if (!user) return res.status(403).json({ status: "error", message: "User not found" });

            // Step D: Invalidate the OLD token (Security requirement: one-time use)
            await dbRun(`DELETE FROM refresh_tokens WHERE token = ?`, [refresh_token]);

            // Step E: Mint the NEW tokens
            const newAccessToken = jwt.sign({ id: decoded.id, role: user.role }, process.env.JWT_ACCESS_SECRET, { expiresIn: '3m' });
            const newRefreshToken = jwt.sign({ id: decoded.id }, process.env.JWT_REFRESH_SECRET, { expiresIn: '5m' });

            // Save the new refresh token
            await dbRun(`INSERT INTO refresh_tokens (token, user_id, expires_at) VALUES (?, ?, datetime('now', '+5 minutes'))`, 
                [newRefreshToken, decoded.id]);

            return res.status(200).json({
                status: "success",
                access_token: newAccessToken,
                refresh_token: newRefreshToken
            });
        });
    } catch (error) {
        return res.status(500).json({ status: "error", message: "Internal server error" });
    }
});

// 4. Logout Endpoint (Destroys the session)
app.post('/auth/logout', async (req, res) => {
    const { refresh_token } = req.body;
    if (refresh_token) {
        // Delete the token from the database so it can never be used again
        await dbRun(`DELETE FROM refresh_tokens WHERE token = ?`, [refresh_token]);
    }
    return res.status(200).json({ status: "success", message: "Logged out successfully" });
});


// ==========================================
// STAGE 3: SECURITY MIDDLEWARE
// ==========================================

// Bouncer 1: API Versioning
const requireApiVersion = (req, res, next) => {
    const version = req.headers['x-api-version'];
    if (version !== '1') {
        return res.status(400).json({ status: "error", message: "API version header required" });
    }
    next();
};

// Bouncer 2: Token Authentication
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    // The header looks like "Bearer eyJhbGciOi..." so we split it to get just the token
    const token = authHeader && authHeader.split(' ')[1]; 

    if (!token) return res.status(401).json({ status: "error", message: "Access token required" });

    // Verify the token hasn't been tampered with and hasn't expired (3 min limit)
    jwt.verify(token, process.env.JWT_ACCESS_SECRET, (err, user) => {
        if (err) return res.status(403).json({ status: "error", message: "Invalid or expired token" });
        req.user = user; // Attach the decoded user data (id, role) to the request!
        next();
    });
};

// Bouncer 3: Admin Role Authorization
const requireAdmin = (req, res, next) => {
    // We already verified the token, so req.user exists. Now we check the role.
    if (!req.user || req.user.role !== 'admin') {
        return res.status(403).json({ status: "error", message: "Admin privileges required" });
    }
    next();
};

// APPLY THE MIDDLEWARE!
// This brilliant line forces Bouncer 1 and 2 on EVERY endpoint that starts with /api/
app.use('/api', requireApiVersion, authenticateToken);


// ==========================================
// STAGE 1 ENDPOINTS (CREATE, READ ONE, DELETE)
// ==========================================

app.post('/api/profiles', requireAdmin, async (req, res) => {
    try {
        const name = req.body?.name;
        if (name === undefined || name === null || String(name).trim() === '') return res.status(400).json({ status: "error", message: "Missing or empty name parameter" });
        if (typeof name !== 'string') return res.status(422).json({ status: "error", message: "name must be a string" });

        const normalizedName = name.trim().toLowerCase();
        const existingProfile = await dbGet(`SELECT * FROM profiles WHERE LOWER(name) = ?`, [normalizedName]);
        if (existingProfile) return res.status(200).json({ status: "success", message: "Profile already exists", data: existingProfile });

        const encodedName = encodeURIComponent(normalizedName);
        const [genderRes, ageRes, natRes] = await Promise.all([
            axios.get(`https://api.genderize.io?name=${encodedName}`),
            axios.get(`https://api.agify.io?name=${encodedName}`),
            axios.get(`https://api.nationalize.io?name=${encodedName}`)
        ]);

        const genderData = genderRes.data;
        const ageData = ageRes.data;
        const natData = natRes.data;

        if (genderData.gender === null || genderData.count === 0) return res.status(502).json({ status: "502", message: "Genderize returned an invalid response" });
        if (ageData.age === null) return res.status(502).json({ status: "502", message: "Agify returned an invalid response" });
        if (!natData.country || natData.country.length === 0) return res.status(502).json({ status: "502", message: "Nationalize returned an invalid response" });

        const gender = genderData.gender;
        const gender_probability = genderData.probability;
        const sample_size = genderData.count;
        const age = ageData.age;
        
        let age_group = "";
        if (age <= 12) age_group = "child";
        else if (age <= 19) age_group = "teenager";
        else if (age <= 59) age_group = "adult";
        else age_group = "senior";

        const bestCountry = natData.country.reduce((prev, current) => (prev.probability > current.probability) ? prev : current);
        const country_id = bestCountry.country_id;
        const country_probability = bestCountry.probability;
        const id = uuidv7();
        const created_at = new Date().toISOString();

        await dbRun(
            `INSERT INTO profiles (id, name, gender, gender_probability, sample_size, age, age_group, country_id, country_probability, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            [id, normalizedName, gender, gender_probability, sample_size, age, age_group, country_id, country_probability, created_at]
        );

        return res.status(201).json({ status: "success", data: { id, name: normalizedName, gender, gender_probability, sample_size, age, age_group, country_id, country_probability, created_at }});
    } catch (error) {
        return res.status(500).json({ status: "error", message: "Internal server error" });
    }
});


// ==========================================
// STAGE 2 ENDPOINTS (SEARCH & FILTER)
// ==========================================

async function fetchProfiles(filters, options) {
    let baseQuery = " FROM profiles WHERE 1=1";
    let params = [];

    if (filters.gender) { baseQuery += " AND LOWER(gender) = ?"; params.push(filters.gender.toLowerCase()); }
    if (filters.age_group) { baseQuery += " AND LOWER(age_group) = ?"; params.push(filters.age_group.toLowerCase()); }
    if (filters.country_id) { baseQuery += " AND UPPER(country_id) = ?"; params.push(filters.country_id.toUpperCase()); }
    
    if (filters.min_age !== undefined) { baseQuery += " AND age >= ?"; params.push(Number(filters.min_age)); }
    if (filters.max_age !== undefined) { baseQuery += " AND age <= ?"; params.push(Number(filters.max_age)); }
    if (filters.min_gender_probability !== undefined) { baseQuery += " AND gender_probability >= ?"; params.push(Number(filters.min_gender_probability)); }
    if (filters.min_country_probability !== undefined) { baseQuery += " AND country_probability >= ?"; params.push(Number(filters.min_country_probability)); }

    const countResult = await dbGet(`SELECT COUNT(*) as total ${baseQuery}`, params);
    const total = countResult.total;

    const validSortColumns = ['age', 'created_at', 'gender_probability'];
    let sortByParam = options.sort_by || options.sortBy;
    let sortColumn = validSortColumns.includes(sortByParam) ? sortByParam : 'created_at';
    
    let orderParam = options.order || options.sortOrder;
    let sortOrder = orderParam && orderParam.toLowerCase() === 'asc' ? 'ASC' : 'DESC';
    
    let page = Math.max(1, parseInt(options.page) || 1);
    let limit = Math.max(1, Math.min(50, parseInt(options.limit) || 10));
    let offset = (page - 1) * limit;

    const dataQuery = `SELECT * ${baseQuery} ORDER BY ${sortColumn} ${sortOrder}, id ASC LIMIT ? OFFSET ?`;
    const data = await dbAll(dataQuery, [...params, limit, offset]);

    return { total, page, limit, data };
}

function parseNLQuery(queryText) {
    if (!queryText || queryText.trim() === '') return null;
    let q = queryText.toLowerCase().replace(/[^a-z0-9\s]/g, '');
    let filters = {};

    let isMale = /\b(male|males|men|boy|boys)\b/.test(q);
    let isFemale = /\b(female|females|women|girl|girls)\b/.test(q);
    if (isMale && !isFemale) filters.gender = 'male';
    if (isFemale && !isMale) filters.gender = 'female';

    if (/\b(child|children)\b/.test(q)) filters.age_group = 'child';
    if (/\b(teenager|teenagers|teens)\b/.test(q)) filters.age_group = 'teenager';
    if (/\b(adult|adults)\b/.test(q)) filters.age_group = 'adult';
    if (/\b(senior|seniors)\b/.test(q)) filters.age_group = 'senior';

    let aboveMatch = q.match(/(?:above|over|older than|greater than)\s+(\d+)/);
    if (aboveMatch) filters.min_age = parseInt(aboveMatch[1], 10) + 1; 
    
    let belowMatch = q.match(/(?:below|under|younger than|less than)\s+(\d+)/);
    if (belowMatch) filters.max_age = parseInt(belowMatch[1], 10) - 1; 

    if (/\byoung\b/.test(q) && !belowMatch) filters.max_age = 25;

    const countryMap = {
        "nigeria": "NG", "kenya": "KE", "cameroon": "CM", "ghana": "GH",
        "south africa": "ZA", "united states": "US", "america": "US", "usa": "US",
        "united kingdom": "GB", "england": "GB", "uk": "GB"
    };

    for (let countryName in countryMap) {
        if (q.includes(countryName)) {
            filters.country_id = countryMap[countryName];
            break;
        }
    }

    if (Object.keys(filters).length === 0 && !/\b(people|persons)\b/.test(q)) return null;
    return filters;
}

// GET Natural Language Search
app.get('/api/profiles/search', async (req, res) => {
    try {
        const { q, page, limit } = req.query;
        if (!q) return res.status(400).json({ status: "error", message: "Missing query parameter 'q'" });

        const filters = parseNLQuery(q);
        if (!filters) return res.status(400).json({ status: "error", message: "Unable to interpret query" });

        const result = await fetchProfiles(filters, { page, limit });
        const total_pages = Math.ceil(result.total / result.limit);
        
        return res.status(200).json({ 
            status: "success", 
            page: Number(result.page), 
            limit: Number(result.limit), 
            total: Number(result.total),
            total_pages: total_pages,
            links: {
                self: `${req.path}?q=${encodeURIComponent(q)}&page=${result.page}&limit=${result.limit}`,
                next: result.page < total_pages ? `${req.path}?q=${encodeURIComponent(q)}&page=${result.page + 1}&limit=${result.limit}` : null,
                prev: result.page > 1 ? `${req.path}?q=${encodeURIComponent(q)}&page=${result.page - 1}&limit=${result.limit}` : null
            },
            data: result.data 
        });
    } catch (error) {
        return res.status(500).json({ status: "error", message: "Internal server error" });
    }
});

// GET Advanced Filtering endpoint 
app.get('/api/profiles', async (req, res) => {
    try {
        const { sort_by, sortBy, order, sortOrder, page, limit, ...filters } = req.query;
        if (filters.min_age && isNaN(filters.min_age)) return res.status(422).json({ status: "error", message: "Invalid parameter type" });

        const options = { sort_by: sort_by || sortBy, order: order || sortOrder, page, limit };
        const result = await fetchProfiles(filters, options);
        const total_pages = Math.ceil(result.total / result.limit) || 1; // Fallback to 1 if empty
        
        return res.status(200).json({ 
            status: "success", 
            page: Number(result.page), 
            limit: Number(result.limit), 
            total: Number(result.total),
            total_pages: total_pages,
            links: {
                self: `${req.path}?page=${result.page}&limit=${result.limit}`,
                next: result.page < total_pages ? `${req.path}?page=${result.page + 1}&limit=${result.limit}` : null,
                prev: result.page > 1 ? `${req.path}?page=${result.page - 1}&limit=${result.limit}` : null
            },
            data: result.data 
        });
    } catch (error) {
        return res.status(500).json({ status: "error", message: "Internal server error" });
    }
});

// ==========================================
// STAGE 3: CSV EXPORT ENDPOINT
// ==========================================
app.get('/api/profiles/export', async (req, res) => {
    try {
        // Extract format and filtering/sorting params
        const { format, sort_by, sortBy, order, sortOrder, ...filters } = req.query;

        if (format !== 'csv') {
            return res.status(400).json({ status: "error", message: "Only CSV format is supported" });
        }

        // We want to export ALL matching records, not just one page, so we use a massive limit
        const options = { sort_by: sort_by || sortBy, order: order || sortOrder, page: 1, limit: 100000 };
        const result = await fetchProfiles(filters, options);

        // Native Node.js trick to convert 2-letter country codes (US) into full names (United States)
        const regionNames = new Intl.DisplayNames(['en'], { type: 'region' });

        // Step 1: The CSV Header row exactly as requested by the TRD
        const headers = ['id', 'name', 'gender', 'gender_probability', 'age', 'age_group', 'country_id', 'country_name', 'country_probability', 'created_at'];

        // Step 2: Map our JSON data into comma-separated strings
        const rows = result.data.map(profile => {
            let countryName = 'Unknown';
            try {
                // Safely convert "NG" to "Nigeria", "US" to "United States", etc.
                countryName = regionNames.of(profile.country_id.toUpperCase());
            } catch (e) {
                console.warn(`Could not map country code: ${profile.country_id}`);
            }

            return [
                profile.id,
                profile.name,
                profile.gender,
                profile.gender_probability,
                profile.age,
                profile.age_group,
                profile.country_id,
                countryName,
                profile.country_probability,
                profile.created_at
            ].join(','); // Join the columns with a comma
        });

        // Step 3: Join the headers and all the rows with a line break (\n)
        const csvData = [headers.join(','), ...rows].join('\n');

        // Step 4: Tell the browser this is a downloadable file, not a web page
        const timestamp = Date.now();
        res.setHeader('Content-Type', 'text/csv');
        res.setHeader('Content-Disposition', `attachment; filename="profiles_${timestamp}.csv"`);
        
        return res.status(200).send(csvData);

    } catch (error) {
        console.error("Export Error:", error);
        return res.status(500).json({ status: "error", message: "Internal server error" });
    }
});

app.get('/', (req, res) => {
    res.status(200).json({ status: "success", message: "Welcome to the Insighta Labs+ API!" });
});


// ==========================================
// STAGE 3: DATABASE INITIALIZATION
// ==========================================

async function initializeDatabaseAndServer() {
    try {
        // Build the original profiles table
        await dbRun(`CREATE TABLE IF NOT EXISTS profiles (
            id TEXT PRIMARY KEY,
            name TEXT UNIQUE,
            gender TEXT,
            gender_probability REAL,
            sample_size INTEGER,
            age INTEGER,
            age_group TEXT,
            country_id TEXT,
            country_probability REAL,
            created_at TEXT
        )`);

        // Build the NEW Users table
        await dbRun(`CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            github_id TEXT UNIQUE,
            username TEXT,
            email TEXT,
            avatar_url TEXT,
            role TEXT DEFAULT 'analyst',
            is_active BOOLEAN DEFAULT 1,
            last_login_at TEXT,
            created_at TEXT
        )`);

        // Build the NEW Refresh Tokens table
        await dbRun(`CREATE TABLE IF NOT EXISTS refresh_tokens (
            token TEXT PRIMARY KEY,
            user_id TEXT,
            expires_at TEXT
        )`);

        console.log("Database tables verified/rebuilt flawlessly.");
        app.listen(PORT, () => console.log(`Insighta Labs+ Backend running on port ${PORT}`));
    } catch (error) {
        console.error("Startup Error:", error);
    }
}

initializeDatabaseAndServer();