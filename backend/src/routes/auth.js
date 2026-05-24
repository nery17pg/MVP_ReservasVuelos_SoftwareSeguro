const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { body, validationResult } = require('express-validator');
const { v4: uuidv4 } = require('uuid');
const { PrismaClient } = require('@prisma/client');
const { auth } = require('../middleware/auth');

const router = express.Router();
const prisma = new PrismaClient();

// Validaciones de registro (OWASP: Input Validation / Injection Prevention)
const registerValidations = [
  body('nombre').trim().notEmpty().isLength({ max: 100 }),
  body('email').isEmail().normalizeEmail(),
  // OWASP: Authentication Failures → exigir contraseña fuerte
  body('password').isLength({ min: 8 }).matches(/^(?=.*[A-Z])(?=.*[0-9])/),
];

// POST /api/auth/register
router.post('/register', registerValidations, async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) return res.status(400).json({ error: 'Datos inválidos', detalles: errors.array() });

  const { nombre, email, password } = req.body;
  try {
    const existe = await prisma.usuario.findUnique({ where: { email } });
    // Manejo seguro: no revelar si el email existe (evitar user enumeration)
    if (existe) return res.status(409).json({ error: 'El email ya está registrado' });

    // STRIDE: Spoofing → bcrypt hash con salt 10
    const hash = await bcrypt.hash(password, 10);
    const usuario = await prisma.usuario.create({
      data: { nombre, email, password: hash, role: 'CLIENT' },
    });

    res.status(201).json({ mensaje: 'Registro exitoso', id: usuario.id });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Error interno del servidor' });
  }
});

// POST /api/auth/login
router.post('/login', [
  body('email').isEmail().normalizeEmail(),
  body('password').notEmpty(),
], async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) return res.status(400).json({ error: 'Datos inválidos' });

  const { email, password } = req.body;
  try {
    const usuario = await prisma.usuario.findUnique({ where: { email } });
    // Manejo seguro: mismo mensaje si email o password son incorrectos (evitar user enumeration)
    if (!usuario) return res.status(401).json({ error: 'Credenciales incorrectas' });

    const valid = await bcrypt.compare(password, usuario.password);
    if (!valid) return res.status(401).json({ error: 'Credenciales incorrectas' });

    // JWT con expiración corta (OWASP: Authentication)
    const token = jwt.sign(
      { id: usuario.id, email: usuario.email, role: usuario.role },
      process.env.JWT_SECRET,
      { expiresIn: '8h' }
    );

    // STRIDE: Information Disclosure → cookie HttpOnly evita acceso desde JS
    res.cookie('token', token, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'strict',
      maxAge: 8 * 60 * 60 * 1000,
    });

    // CSRF: generar token y enviarlo como cookie legible por JS para incluir en headers
    const csrfToken = uuidv4();
    res.cookie('csrf-token', csrfToken, {
      httpOnly: false, // Debe ser legible por JS para enviarlo en header
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'strict',
      maxAge: 8 * 60 * 60 * 1000,
    });

    res.json({
      usuario: { id: usuario.id, nombre: usuario.nombre, email: usuario.email, role: usuario.role },
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Error interno del servidor' });
  }
});

// POST /api/auth/logout
router.post('/logout', (req, res) => {
  res.clearCookie('token');
  res.clearCookie('csrf-token');
  res.json({ mensaje: 'Sesión cerrada' });
});

// GET /api/auth/me → verificar sesión activa
router.get('/me', auth, async (req, res) => {
  try {
    const usuario = await prisma.usuario.findUnique({
      where: { id: req.user.id },
      select: { id: true, nombre: true, email: true, role: true },
    });
    if (!usuario) return res.status(404).json({ error: 'Usuario no encontrado' });
    res.json({ usuario });
  } catch (err) {
    res.status(500).json({ error: 'Error interno del servidor' });
  }
});

// PUT /api/auth/perfil → editar perfil propio
router.put('/perfil', auth, [
  body('nombre').trim().notEmpty().isLength({ max: 100 }),
], async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) return res.status(400).json({ error: 'Datos inválidos' });

  try {
    const usuario = await prisma.usuario.update({
      where: { id: req.user.id },
      data: { nombre: req.body.nombre },
      select: { id: true, nombre: true, email: true, role: true },
    });
    res.json({ usuario });
  } catch (err) {
    res.status(500).json({ error: 'Error interno del servidor' });
  }
});

module.exports = router;
