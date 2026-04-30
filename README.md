# Insighta Labs+ Backend API

Insighta Labs+ is a secure, Role-Based Access Control (RBAC) backend system designed to collect, store, and intelligently query demographic profile data. It serves as the single source of truth for both the Insighta CLI application and the Web Portal.

## 🏗 System Architecture
The backend is built on **Node.js** and **Express.js**, utilizing an embedded **SQLite3** database for persistent storage across container restarts. 

The system integrates with three external APIs (Genderize, Agify, and Nationalize) to synthesize probabilistic demographic data. Security is enforced globally via custom Express middleware that checks for standard API versioning (`X-API-Version: 1`), validates cryptographic tokens, and verifies user roles before allowing access to the database layer.

## 🔐 Authentication Flow
The system utilizes **GitHub OAuth2** for identity verification.
1. The user navigates to `/auth/github` and is redirected to GitHub's authorization portal.
2. Upon approval, GitHub redirects the user to our `/auth/github/callback` endpoint with an authorization code.
3. The backend securely exchanges this code for a GitHub Access Token, fetches the user's profile and email, and saves/updates the user in the local `users` table (generating a UUID v7).
4. The system issues our own internal JSON Web Tokens (JWT) to establish the session.

## 🎟 Token Handling Approach
We employ a dual-token JWT architecture for maximum security:
* **Access Tokens (3-minute expiry):** Used to authorize standard API requests. They contain the user's ID and Role. Because they expire so quickly, a compromised token is practically useless.
* **Refresh Tokens (5-minute expiry):** Used at the `/auth/refresh` endpoint to silently mint a new pair of tokens without forcing the user to log in again. 

**Security Measures:**
* Refresh tokens are stored in a dedicated `refresh_tokens` database table.
* **One-Time Use:** The moment a refresh token is used, it is deleted from the database.
* **Logout:** Hitting the `/auth/logout` endpoint immediately deletes the token from the database, severing the session globally.

## 🛡 Role Enforcement Logic
Users are assigned one of two roles in the database: `admin` or `analyst`.
* **Analyst (Default):** Has read-only access. They can hit the search, filter, and export endpoints.
* **Admin:** Has full access. Only Admins can hit the `POST /api/profiles` endpoint to trigger external API calls and create new profiles in the database.

This is enforced using the `requireAdmin` middleware, which decodes the JWT, checks `req.user.role`, and blocks unauthorized attempts with a `403 Forbidden` status.

## 🧠 Natural Language Parsing Approach
The `/api/profiles/search?q=` endpoint allows non-technical users to query the database using plain English (e.g., *"adult males from kenya"*). 

The `parseNLQuery` engine processes this using structured Regular Expressions:
1. **Sanitization:** Strips special characters and converts to lowercase.
2. **Gender Matching:** Detects exact word boundaries for male/female variations. If both are detected ("males and females"), the filter is dropped to return all.
3. **Age Groups:** Maps words like "teens" or "children" to strict database age_groups.
4. **Mathematical Bounds:** Uses regex capture groups to translate phrases like "above 30" into strict SQL logic (`age >= 31`). Identifies "young" strictly as `age <= 25`.
5. **Country Mapping:** Maps plain English country names (e.g., "Nigeria", "United States", "UK") to their corresponding 2-letter ISO country codes.

## 💻 CLI & Web Usage (Expected)
This backend powers the Insighta Labs ecosystem.
* Users can authenticate via the Web Portal using standard OAuth redirects.
* Users can authenticate via the CLI using a local callback server to catch the GitHub OAuth redirect and store credentials in `~/.insighta/credentials.json`.
* Both interfaces must attach `Authorization: Bearer <token>` and `X-API-Version: 1` headers to all `/api/*` requests.

## 🚀 Setup & Installation
1. Clone the repository.
2. Run `npm install`
3. Create a `.env` file based on the environment variables needed:
   ```env
   PORT=3000
   GITHUB_CLIENT_ID=your_id
   GITHUB_CLIENT_SECRET=your_secret
   JWT_ACCESS_SECRET=your_access_secret
   JWT_REFRESH_SECRET=your_refresh_secret