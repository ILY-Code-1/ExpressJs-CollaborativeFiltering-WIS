const express = require('express');
const crypto = require('crypto');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const db = require('../config/db');

const router = express.Router();

const JWT_SECRET = process.env.JWT_SECRET || 'ganti-secret-ini-di-env';
const QR_ACCESS_EXPIRES = process.env.QR_ACCESS_EXPIRES || '2h';
const QR_REFRESH_HOURS = Number(process.env.QR_REFRESH_HOURS || 12);

const qrLoginLimiter = rateLimit({
  windowMs: 5 * 60 * 1000,
  max: 15,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: 'Terlalu banyak percobaan login. Coba lagi dalam 5 menit.'
  }
});

function hashToken(raw) {
  return crypto.createHash('sha256').update(raw).digest('hex');
}

async function verifyQrTokenDb(rawToken) {
  if (!rawToken || typeof rawToken !== 'string' || !rawToken.trim()) {
    return { errorStatus: 400, message: 'Token QR wajib disertakan' };
  }

  const tokenHash = hashToken(rawToken.trim());

  const [rows] = await db.execute(
    `SELECT
       qt.id AS qr_token_id,
       qt.area_id,
       qt.status AS token_status,
       qt.expires_at,
       qt.revoked_at,
       a.code AS area_code,
       a.name AS area_name,
       a.location_detail,
       a.is_active AS area_is_active
     FROM area_qr_tokens qt
     JOIN area a ON qt.area_id = a.id
     WHERE qt.token_hash = ?
     LIMIT 1`,
    [tokenHash]
  );

  const record = rows[0];
  if (!record || !record.area_is_active) {
    return { errorStatus: 404, message: 'Token QR tidak ditemukan atau area tidak aktif' };
  }

  const isExpired = new Date() > new Date(record.expires_at);
  if (record.token_status !== 'active' || record.revoked_at !== null || isExpired) {
    return { errorStatus: 410, message: 'Token QR sudah tidak aktif atau kedaluwarsa' };
  }

  const [cfRows] = await db.execute(
    `SELECT priority_label, last_run_at
     FROM cf_recommendations
     WHERE area_id = ?
     ORDER BY last_run_at DESC, id DESC
     LIMIT 1`,
    [record.area_id]
  );

  return {
    record,
    cfPriority: {
      label: cfRows[0]?.priority_label || 'Data Belum Cukup',
      last_run_at: cfRows[0]?.last_run_at || null
    }
  };
}

async function issueQrTokens(userId, username, role, areaId) {
  const access_token = jwt.sign(
    {
      sub: userId,
      username,
      role,
      area_id: areaId,
      scope: 'qr_area'
    },
    JWT_SECRET,
    { expiresIn: QR_ACCESS_EXPIRES }
  );

  const rawRefreshToken = crypto.randomBytes(40).toString('hex');
  const tokenHash = hashToken(rawRefreshToken);

  await db.execute(
    `INSERT INTO refresh_tokens (user_id, area_id, login_source, token_hash, expires_at, created_at)
     VALUES (?, ?, 'qr_area', ?, DATE_ADD(NOW(), INTERVAL ? HOUR), NOW())`,
    [userId, areaId, tokenHash, QR_REFRESH_HOURS]
  );

  return { access_token, refresh_token: rawRefreshToken };
}

// [GET] /api/auth/qr-area/verify?token=...
router.get('/qr-area/verify', async (req, res) => {
  try {
    const result = await verifyQrTokenDb(req.query.token);
    if (result.errorStatus) {
      return res.status(result.errorStatus).json({
        success: false,
        message: result.message
      });
    }

    const { record, cfPriority } = result;
    return res.status(200).json({
      success: true,
      message: 'Token QR valid',
      data: {
        area: {
          id: record.area_id,
          code: record.area_code,
          name: record.area_name,
          location_detail: record.location_detail
        },
        cf_priority: cfPriority
      }
    });
  } catch (err) {
    console.error('GET /api/auth/qr-area/verify error:', err);
    return res.status(500).json({
      success: false,
      message: 'Terjadi kesalahan pada server'
    });
  }
});

// [POST] /api/auth/qr-area/login
router.post('/qr-area/login', qrLoginLimiter, async (req, res) => {
  try {
    const { qr_token, username, pin } = req.body || {};
    const cleanUsername = typeof username === 'string' ? username.trim().toLowerCase() : '';
    const cleanPin = typeof pin === 'string' ? pin.trim() : String(pin ?? '');

    const qrCheck = await verifyQrTokenDb(qr_token);
    if (qrCheck.errorStatus) {
      return res.status(qrCheck.errorStatus).json({
        success: false,
        message: qrCheck.message
      });
    }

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

    const [userRows] = await db.execute(
      `SELECT id, full_name, username, role, pin_hash, pin_status, is_active
       FROM users
       WHERE username = ?
       LIMIT 1`,
      [cleanUsername]
    );

    const user = userRows[0];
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

    const role = String(user.role).toLowerCase();
    const areaId = qrCheck.record.area_id;

    if (role === 'cleaner') {
      const now = new Date();
      const activePeriod = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}`;

      const [plotRows] = await db.execute(
        `SELECT id
         FROM cleaner_plottings
         WHERE user_id = ?
           AND area_id = ?
           AND period_month = ?
           AND is_active = 1
         LIMIT 1`,
        [user.id, areaId, activePeriod]
      );

      if (plotRows.length === 0) {
        return res.status(403).json({
          success: false,
          message: 'Anda tidak memiliki plotting aktif untuk area ini pada periode berjalan'
        });
      }
    } else if (!['supervisor', 'admin'].includes(role)) {
      return res.status(403).json({
        success: false,
        message: 'Peran akun tidak dikenali'
      });
    }

    const tokens = await issueQrTokens(user.id, user.username, user.role, areaId);
    const redirect_to =
      role === 'cleaner'
        ? `/cleaner/checklist-form/${areaId}`
        : `/supervisor/inspection-form/${areaId}`;

    return res.status(200).json({
      success: true,
      message: 'Login QR berhasil',
      data: {
        access_token: tokens.access_token,
        refresh_token: tokens.refresh_token,
        redirect_to,
        area_id: areaId,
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
    console.error('POST /api/auth/qr-area/login error:', err);
    return res.status(500).json({
      success: false,
      message: 'Terjadi kesalahan pada server'
    });
  }
});

// [POST] /api/auth/qr-area/refresh-token
router.post('/qr-area/refresh-token', async (req, res) => {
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
      `SELECT rt.id, rt.user_id, rt.area_id, rt.expires_at, rt.revoked_at,
              u.username, u.role, u.is_active, u.pin_status
       FROM refresh_tokens rt
       JOIN users u ON rt.user_id = u.id
       WHERE rt.token_hash = ? AND rt.login_source = 'qr_area'
       LIMIT 1`,
      [tokenHash]
    );

    const record = rows[0];
    if (!record || record.revoked_at !== null || new Date() >= new Date(record.expires_at)) {
      return res.status(401).json({
        success: false,
        message: 'Refresh token QR tidak valid atau sudah kedaluwarsa'
      });
    }

    if (!record.is_active || record.pin_status === 'disabled') {
      await db.execute(`UPDATE refresh_tokens SET revoked_at = NOW() WHERE id = ?`, [record.id]);
      return res.status(403).json({
        success: false,
        message: 'Akun tidak aktif'
      });
    }

    await db.execute(`UPDATE refresh_tokens SET revoked_at = NOW() WHERE id = ?`, [record.id]);

    const tokens = await issueQrTokens(record.user_id, record.username, record.role, record.area_id);

    return res.status(200).json({
      success: true,
      message: 'Token sesi QR berhasil diperbarui',
      data: {
        access_token: tokens.access_token,
        refresh_token: tokens.refresh_token,
        area_id: record.area_id
      }
    });
  } catch (err) {
    console.error('POST /api/auth/qr-area/refresh-token error:', err);
    return res.status(500).json({
      success: false,
      message: 'Terjadi kesalahan pada server'
    });
  }
});

// [POST] /api/auth/qr-area/logout
router.post('/qr-area/logout', async (req, res) => {
  try {
    const { refresh_token } = req.body || {};
    if (refresh_token && typeof refresh_token === 'string') {
      const tokenHash = hashToken(refresh_token);
      await db.execute(
        `UPDATE refresh_tokens
         SET revoked_at = NOW()
         WHERE token_hash = ? AND login_source = 'qr_area' AND revoked_at IS NULL`,
        [tokenHash]
      );
    }

    return res.status(200).json({
      success: true,
      message: 'Sesi QR berhasil diakhiri'
    });
  } catch (err) {
    console.error('POST /api/auth/qr-area/logout error:', err);
    return res.status(500).json({
      success: false,
      message: 'Terjadi kesalahan pada server'
    });
  }
});

module.exports = router;