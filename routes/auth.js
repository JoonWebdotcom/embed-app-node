// routes/auth.js
const express = require('express');
const router = express.Router();
const { OAuth, Helper, Context } = require('@joonweb/joonweb-sdk');

// REMOVE: Context.init() from here - it's already done in server.js

const oauth = new OAuth({
    clientId: process.env.JOONWEB_CLIENT_ID,
    clientSecret: process.env.JOONWEB_CLIENT_SECRET,
    redirectUri: `${process.env.APP_URL}/auth/callback`,
    scopes: ['read_products', 'write_products', 'read_orders', 'write_orders']
});

// Install route (JoonWeb-style: /auth?site=store.joonweb.com)
router.get('/', (req, res) => {
    const sessionManager = req.sessionManager; // Get from middleware
    const site = req.query.site;
    
    if (!site) {
        return res.status(400).json({ error: 'Missing Site parameter' });
    }
    
    // Sanitize domain
    const sanitizedSite = Helper.sanitizeDomain(site);
    if (!sanitizedSite) {
        return res.status(400).json({ error: 'Invalid Site domain' });
    }
    
    // Generate OAuth URL
    const auth = oauth.beginAuth(sanitizedSite);
    
    // Store state in session
    req.session.oauth_state = auth.state;
    req.session.site = sanitizedSite;
    
    // Redirect to JoonWeb OAuth
    res.redirect(auth.url);
});

// Callback route - Enhanced to save session to storage
router.get('/callback', async (req, res) => {
    try {
        const sessionManager = req.sessionManager; // Get from middleware
        
        console.log("Callback hit with params:", req.query);
        
        // Verify state parameter
        // if (!req.query.state || req.query.state !== req.session.oauth_state) {
        //     throw new Error('Invalid state parameter');
        // }
        
        const site = req.query.site;
        if (!site) {
            throw new Error('Site not found in session');
        }
        
        // Use SDK to exchange code for token
        const tokenData = await oauth.exchangeCodeForToken(
            req.query.code,
            site
        );
        
        console.log("Token exchange successful for site:", site);
        
        // Store session using the pluggable storage
        const session = await sessionManager.startSession(site, {
            access_token: tokenData.access_token,
            scope: tokenData.scope,
            expires_in: tokenData.expires_in,
            associated_user: tokenData.associated_user || null
        });
        
        // Store additional info in HTTP session
        req.session.joonweb_site = site;
        req.session.joonweb_access_token = tokenData.access_token;
        req.session.joonweb_user = tokenData.associated_user;

         // Build embed URL
        const embedUrl = oauth.getEmbedUrl(site, req.query.site_hash, req.query.app_slug);
        // Redirect to embedded app
        res.redirect(embedUrl);

        
    } catch (error) {
        console.error('OAuth callback error:', error);
        
        // Clean up on error
        if (req.session.site && req.sessionManager) {
            await req.sessionManager.destroySession(req.session.site);
        }
        
        res.status(400).render('error', { 
            message: 'Installation failed',
            error: error.message 
        });
    }
});

// Add logout endpoint
router.get('/logout', async (req, res) => {
    const sessionManager = req.sessionManager;
    const site = req.query.site || req.session.joonweb_site;
    
    if (site) {
        await sessionManager.destroySession(site);
        console.log(`Session destroyed for site: ${site}`);
    }
    
    req.session.destroy();
    res.redirect('/');
});

module.exports = router;