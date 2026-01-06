// routes/index.js
const express = require('express');
const router = express.Router();
const { JoonWebAPI, Helper } = require('@joonweb/joonweb-sdk');
// Verify HMAC function (from your PHP)
function verifyJoonWebHmac(params) {
  const crypto = require('crypto');

  if (!params.hmac) return false;

  const hmac = params.hmac;
  delete params.hmac;

  // 1️⃣ Sort params
  const message = Object.keys(params)
    .sort()
    .map((key) => {
      const k = encodeURIComponent(key).replace(/%20/g, '+');
      const v = encodeURIComponent(String(params[key])).replace(/%20/g, '+');
      return `${k}=${v}`;
    })
    .join('&');

  // 2️⃣ Calculate HMAC (hex)
  const calculatedHmac = crypto
    .createHmac('sha256', process.env.JOONWEB_CLIENT_SECRET)
    .update(message)
    .digest('hex');

  // 3️⃣ Timing-safe hex comparison
  return crypto.timingSafeEqual(
    Buffer.from(hmac, 'hex'),
    Buffer.from(calculatedHmac, 'hex')
  );
}

// Main app entry (like your PHP index.php)
router.get('/', async (req, res) => {
    // Get sessionManager from request (attached in server.js middleware)
    const sessionManager = req.sessionManager;
    
    // Health check
    if (req.query.health_check) {
        return res.type('text/plain').send('OK');
    }
    
    // Handle embedded app parameters (from your PHP)
    if (req.query.session && req.query.id_token && req.query.site) {
        // Verify HMAC first
        if (!verifyJoonWebHmac(req.query)) {
          console.log('Invalid HMAC signatures: ', JSON.stringify(req.query));
            return res.status(401).send('Invalid HMAC signaturexs');
        }
        
        // Decode JWT token
        const idToken = Helper.decodeSessionToken(req.query.id_token);
        
        if (idToken) {
            // Get token from storage (now uses pluggable storage)
            const tokenData = await getStoredTokenFromStorage(req.query.site, sessionManager);
            
            if (tokenData) {
                await sessionManager.startSession(req.query.site, tokenData);
                req.session.joonweb_session = req.query.session;
                req.session.joonweb_user = idToken.sub;
            } else {
                return res.status(401).send('Invalid Tokens');
            }
        } else {
            return res.status(401).send('Expired Token');
        }
    }

    // Check authentication
    const site = req.query.site || req.query.site;
    if (!site || !(await sessionManager.isAuthenticated(site))) {
        if (sessionManager.isEmbeddedRequest(req.headers)) {
            return res.render('loading');
        }
        // Not installed, redirect to install
        return res.redirect(`/auth?site=${site}`);
    }
    
    // Use the SDK
    const accessToken = await sessionManager.getAccessToken(site);
    const api = new JoonWebAPI(accessToken, site);
    
    try {
        // Get site info using SDK
        const siteInfo = await api.site.get();
        
        // Load dashboard
        res.render('dashboard', {
            site: siteInfo.site,
            api: api // Pass API instance to view
        });
        
    } catch (error) {
        console.error('API Error:', error);
        await sessionManager.destroySession(site);
        res.status(500).render('error', { 
            message: 'Session expired',
            error: error.message 
        });
    }
});

// API endpoint (for AJAX calls from your app)
router.get('/api/products', async (req, res) => {
    const sessionManager = req.sessionManager;
    const site = req.query.site || req.headers['x-joonweb-site'];
    
    if (!site || !(await sessionManager.isAuthenticated(site))) {
        return res.status(401).json({ error: 'Not authenticated' });
    }
    
    const accessToken = await sessionManager.getAccessToken(site);
    const api = new JoonWebAPI(accessToken, site);
    
    try {
        const products = await api.product.all(req.query);
        res.json(products);
    } catch (error) {
        res.status(error.status || 500).json({ 
            error: error.message,
            details: error.data 
        });
    }
});

// Helper function - updated to use sessionManager parameter
async function getStoredTokenFromStorage(site, sessionManager) {
    const data = await sessionManager.getSessionData(site);
    return data || null;
}

module.exports = router;