
const jwt = require('jsonwebtoken');

const SECRET_KEY = 'mySecretKeyVVCE';

function authMiddleware(req, res, next) {

    const authHeader = req.headers['authorization'];

    // Extract token from Authorization header
    const token = authHeader && authHeader.split(' ')[1];

    // split(' ') separates Bearer and the token.
    // [1] extracts the actual JWT.
    // If the header is missing, token becomes undefined.

    if (!token) {
        return res.status(401).json({
            message: 'Access denied. Token missing.'
        });
    }

    try {
        const decoded = jwt.verify(token, SECRET_KEY);

        // Verifies the token using the secret key.
        // Checks the token signature and expiration.
        // Returns decoded payload if verification succeeds.

        req.user = decoded;

        // Stores decoded user information in request object.
        // Can be accessed using req.user.

        next();

    } catch (error) {
        res.status(403).json({
            message: 'Invalid or expired token'
        });
    }
}

module.exports = authMiddleware;
