const jwt = require('jsonwebtoken')

const authHeader = (req,res,next) => {
    const auth = req.headers['authorization']
    console.log(req.headers)

    if(!auth || !auth.startsWith('Bearer ')) {
        return res.status(401).json({
            message: "auth token expected"
        })
    }
    const token = auth.split(' ')[1];

    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);

        req.user = decoded;   // attach user info to request
        next();               // allow request to continue

    } catch (error) {
        return res.status(401).json({
            message: "Invalid or expired token"
        });
    }
}

module.exports = authHeader;