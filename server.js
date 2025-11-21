const express = require('express');
const crypto = require('crypto');

const app = express();
app.use(express.json());

/**
 * Obtiene la clave AES-256 desde la env var TELEGRAM_START_KEY
 * Debe tener exactamente 32 caracteres (32 bytes).
 */
function getKey() {
  const keyStr = process.env.TELEGRAM_START_KEY;
  if (!keyStr) {
    throw new Error('TELEGRAM_START_KEY no está definida en el entorno');
  }
  if (keyStr.length !== 32) {
    throw new Error(
      `TELEGRAM_START_KEY debe tener 32 caracteres, longitud actual: ${keyStr.length}`,
    );
  }
  return Buffer.from(keyStr, 'utf8');
}

/**
 * Convierte Buffer → base64 URL-safe sin padding (=)
 */
function toBase64Url(buf) {
  return buf
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

/**
 * Convierte base64 URL-safe → Buffer
 */
function fromBase64Url(token) {
  let base64 = token.replace(/-/g, '+').replace(/_/g, '/');
  const pad = base64.length % 4;
  if (pad) base64 += '='.repeat(4 - pad);
  return Buffer.from(base64, 'base64');
}

/**
 * Cifra un objeto JSON arbitrario con AES-256-GCM
 * y devuelve el token base64url(IV + ciphertext + tag)
 */
function encryptJson(payloadObj) {
  const key = getKey();
  const jsonStr = JSON.stringify(payloadObj);
  const iv = crypto.randomBytes(12); // recomendado para GCM

  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([
    cipher.update(jsonStr, 'utf8'),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();

  const combined = Buffer.concat([iv, ciphertext, tag]);
  return toBase64Url(combined);
}

/**
 * Descifra un token generado con encryptJson
 * y devuelve el objeto JSON original
 */
function decryptToken(token) {
  const key = getKey();
  const buf = fromBase64Url(token);

  if (buf.length < 12 + 16) {
    throw new Error('Token demasiado corto (IV + tag no válidos)');
  }

  const iv = buf.subarray(0, 12);
  const tag = buf.subarray(buf.length - 16);
  const ciphertext = buf.subarray(12, buf.length - 16);

  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);

  const decrypted = Buffer.concat([
    decipher.update(ciphertext),
    decipher.final(),
  ]);

  const jsonStr = decrypted.toString('utf8');
  return JSON.parse(jsonStr);
}

/**
 * Healthcheck básico
 */
app.get('/', (req, res) => {
  res.json({ status: 'ok', service: 'telegram-crypto-service' });
});

/**
 * POST /encrypt
 * Body esperado:
 *   {
 *     "slug": "...",
 *     "id": "..."
 *   }
 *
 * Respuesta:
 *   {
 *     "token": "base64url..."
 *   }
 *
 * El payload interno cifrado será:
 *   { "s": "<slug>", "i": "<id>" }
 */
app.post('/encrypt', (req, res) => {
  try {
    const { slug, id } = req.body || {};

    if (!slug || !id) {
      return res.status(400).json({
        error: "Campos 'slug' e 'id' son obligatorios",
      });
    }

    const payload = { s: slug, i: id };
    const token = encryptJson(payload);

    return res.json({ token });
  } catch (err) {
    console.error('Error en /encrypt:', err);
    return res.status(500).json({ error: 'Internal error', detail: err.message });
  }
});

/**
 * POST /decrypt
 * Body esperado:
 *   {
 *     "token": "base64url..."
 *   }
 *
 * Respuesta:
 *   {
 *     "payload": { "s": "...", "i": "..." }
 *   }
 */
app.post('/decrypt', (req, res) => {
  try {
    const { token } = req.body || {};

    if (!token) {
      return res.status(400).json({
        error: "Campo 'token' es obligatorio",
      });
    }

    const payload = decryptToken(token);

    return res.json({ payload });
  } catch (err) {
    console.error('Error en /decrypt:', err);
    return res.status(400).json({ error: 'Token inválido', detail: err.message });
  }
});

// Arranque del servidor
const port = process.env.PORT || 3000;
app.listen(port, () => {
  console.log(`telegram-crypto-service escuchando en puerto ${port}`);
});
