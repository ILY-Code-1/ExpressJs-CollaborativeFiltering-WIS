const express = require('express');
const crypto = require('crypto');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const db = require('../config/db');

const router = express.Router();

const JWT_SECRET = process.env.JWT_SECRET || 'ganti-secret-ini-di-env';
const ACCESS_TOKEN_EXPIRES = process.env.ACCESS_TOKEN_EXPIRES || '30m';
const REFRESH_TOKEN_DAYS = Number(process.env.REFRESH_TOKEN_DAYS || 7);

const loginLimiter = rateLimit({
  windowMs: 5 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: 'Terlalu banyak percobaan login. Coba lagi dalam 5 menit.'
  }
});

function hashToken(rawToken) {
  return crypto.createHash('sha256').update(rawToken).digest('hex');
}

async function issuePortalTokens(user) {
  const access_token = jwt.sign(
    {
      sub: user.id,
      username: user.username,
      role: user.role,
      scope: 'portal'
    },
    JWT_SECRET,
    { expiresIn: ACCESS_TOKEN_EXPIRES }
  );

  const rawRefreshToken = crypto.randomBytes(40).toString('hex');
  const tokenHash = hashToken(rawRefreshToken);

  await db.execute(
    `INSERT INTO refresh_tokens (user_id, area_id, login_source, token_hash, expires_at, created_at)
     VALUES (?, NULL, 'portal', ?, DATE_ADD(NOW(), INTERVAL ? DAY), NOW())`,
    [user.id, tokenHash, REFRESH_TOKEN_DAYS]
  );

  return { access_token, refresh_token: rawRefreshToken };
}

// [POST] /api/auth/login
router.post('/login', loginLimiter, async (req, res) => {
  try {
    const { username, pin } = req.body || {};
    const cleanUsername = typeof username === 'string' ? username.trim().toLowerCase() : '';
    const cleanPin = typeof pin === 'string' ? pin.trim() : String(pin ?? '');

    if (!cleanUsername || cleanUsername.length < 5) {
      return res.status(400).json({
        success: false,
        message: 'Username wajib diisi (minimal 5 karakter)'
      });
    }

    if (!/^\d{6}$/.test(cleanPin)) {
      return res.status(400).json({
        success: false,
        message: 'PIN harus berupa 6 digit angka'
      });
    }

    const [rows] = await db.execute(
      `SELECT id, full_name, username, role, pin_hash, pin_status, is_active
       FROM users
       WHERE username = ?
       LIMIT 1`,
      [cleanUsername]
    );

    const user = rows[0];
    const pinValid = user ? await bcrypt.compare(cleanPin, user.pin_hash) : false;

    if (!user || !pinValid) {
      return res.status(401).json({
        success: false,
        message: 'Username atau PIN tidak valid'
      });
    }

    if (!user.is_active || user.pin_status === 'disabled') {
      return res.status(403).json({
        success: false,
        message: 'Akun tidak aktif'
      });
    }

    if (!['admin', 'supervisor'].includes(String(user.role).toLowerCase())) {
      return res.status(403).json({
        success: false,
        message: 'Portal ini khusus untuk akun Admin atau Supervisor'
      });
    }

    const tokens = await issuePortalTokens(user);

    return res.status(200).json({
      success: true,
      message: 'Login berhasil',
      data: {
        access_token: tokens.access_token,
        refresh_token: tokens.refresh_token,
        user: {
          id: user.id,
          full_name: user.full_name,
          username: user.username,
          role: user.role,
          pin_status: user.pin_status
        }
      }
    });
  } catch (err) {
    console.error('POST /api/auth/login error:', err);
    return res.status(500).json({
      success: false,
      message: 'Terjadi kesalahan pada server'
    });
  }
});

// [POST] /api/auth/refresh-token
router.post('/refresh-token', async (req, res) => {
  try {
    const { refresh_token } = req.body || {};
    if (!refresh_token || typeof refresh_token !== 'string') {
      return res.status(400).json({
        success: false,
        message: 'Refresh token wajib disertakan'
      });
    }

    const tokenHash = hashToken(refresh_token);
    const [rows] = await db.execute(
      `SELECT rt.id, rt.user_id, rt.expires_at, rt.revoked_at, u.username, u.role, u.is_active, u.pin_status
       FROM refresh_tokens rt
       JOIN users u ON rt.user_id = u.id
       WHERE rt.token_hash = ? AND rt.login_source = 'portal'
       LIMIT 1`,
      [tokenHash]
    );

    const record = rows[0];
    if (!record || record.revoked_at !== null || new Date() >= new Date(record.expires_at)) {
      return res.status(401).json({
        success: false,
        message: 'Refresh token tidak valid atau sudah kedaluwarsa'
      });
    }

    if (
      !record.is_active ||
      record.pin_status === 'disabled' ||
      !['admin', 'supervisor'].includes(String(record.role).toLowerCase())
    ) {
      await db.execute(`UPDATE refresh_tokens SET revoked_at = NOW() WHERE id = ?`, [record.id]);
      return res.status(403).json({
        success: false,
        message: 'Akun tidak aktif atau tidak memiliki akses portal'
      });
    }

    await db.execute(`UPDATE refresh_tokens SET revoked_at = NOW() WHERE id = ?`, [record.id]);

    const tokens = await issuePortalTokens({
      id: record.user_id,
      username: record.username,
      role: record.role
    });

    return res.status(200).json({
      success: true,
      message: 'Token berhasil diperbarui',
      data: {
        access_token: tokens.access_token,
        refresh_token: tokens.refresh_token
      }
    });
  } catch (err) {
    console.error('POST /api/auth/refresh-token error:', err);
    return res.status(500).json({
      success: false,
      message: 'Terjadi kesalahan pada server'
    });
  }
});

// [POST] /api/auth/logout
router.post('/logout', async (req, res) => {
  try {
    const { refresh_token } = req.body || {};
    if (refresh_token && typeof refresh_token === 'string') {
      const tokenHash = hashToken(refresh_token);
      await db.execute(
        `UPDATE refresh_tokens
         SET revoked_at = NOW()
         WHERE token_hash = ? AND revoked_at IS NULL`,
        [tokenHash]
      );
    }

    return res.status(200).json({
      success: true,
      message: 'Logout berhasil'
    });
  } catch (err) {
    console.error('POST /api/auth/logout error:', err);
    return res.status(500).json({
      success: false,
      message: 'Terjadi kesalahan pada server'
    });
  }
});

module.exports = router;