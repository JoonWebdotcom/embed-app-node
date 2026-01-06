// routes/webhooks.js
const express = require('express');
const router = express.Router();
const crypto = require('crypto');

// Verify webhook signature
function verifyWebhookSignature(body, signature, secret) {
    const hmac = crypto.createHmac('sha256', secret);
    const digest = hmac.update(body).digest('hex');
    return crypto.timingSafeEqual(
        Buffer.from(digest, 'hex'),
        Buffer.from(signature, 'hex')
    );
}

// App uninstalled webhook
router.post('/uninstalled', async (req, res) => {
    try {
        // Get sessionManager from Context (not from request since this is a webhook)
        const { Context } = require('@joonweb/joonweb-sdk');
        const sessionManager = Context.getSessionStorage();
        
        // Verify webhook signature
        const signature = req.headers['x-joonweb-hmac-sha256'];
        const rawBody = JSON.stringify(req.body);
        
        if (!verifyWebhookSignature(rawBody, signature, process.env.JOONWEB_CLIENT_SECRET)) {
            return res.status(401).send('Invalid signature');
        }
        
        const { site_domain } = req.body;
        
        if (site_domain) {
            await sessionManager.destroySession(site_domain);
            console.log(`Session destroyed via webhook for site: ${site_domain}`);
        }
        
        res.status(200).send('OK');
    } catch (error) {
        console.error('Webhook error:', error);
        res.status(500).send('Error');
    }
});

module.exports = router;