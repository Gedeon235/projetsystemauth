const express = require('express');
const User = require('../models/User');
const { generateToken } = require('../middleware/auth');

const router = express.Router();

// Route d'inscription
router.post('/register', async (req, res) => {
  try {
    const { username, email, password } = req.body;

    // Validation des champs requis
    if (!username || !email || !password) {
      return res.status(400).json({ message: 'Tous les champs sont obligatoires' });
    }

    // Vérification si l'utilisateur existe déjà
    const existingUser = await User.findOne({
      $or: [{ email }, { username }]
    });

    if (existingUser) {
      return res.status(400).json({ 
        message: 'Un utilisateur avec cet email ou nom d\'utilisateur existe déjà' 
      });
    }

    // Création du nouvel utilisateur
    const newUser = new User({ username, email, password });
    await newUser.save();

    // Génération du token JWT
    const token = generateToken(newUser._id);

    // Réponse sans le mot de passe
    const userResponse = {
      id: newUser._id,
      username: newUser.username,
      email: newUser.email
    };

    res.status(201).json({
      message: 'Utilisateur créé avec succès',
      user: userResponse,
      token
    });
  } catch (error) {
    if (error.name === 'ValidationError') {
      const errors = Object.values(error.errors).map(err => err.message);
      return res.status(400).json({ message: 'Données invalides', errors });
    }
    res.status(500).json({ message: 'Erreur lors de la création de l\'utilisateur' });
  }
});

// Route de connexion
router.post('/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    // Validation des champs requis
    if (!email || !password) {
      return res.status(400).json({ message: 'Email et mot de passe requis' });
    }

    // Recherche de l'utilisateur
    const user = await User.findOne({ email });
    if (!user) {
      return res.status(401).json({ message: 'Email ou mot de passe incorrect' });
    }

    // Vérification du mot de passe
    const isPasswordValid = await user.comparePassword(password);
    if (!isPasswordValid) {
      return res.status(401).json({ message: 'Email ou mot de passe incorrect' });
    }

    // Génération du token JWT
    const token = generateToken(user._id);

    // Réponse sans le mot de passe
    const userResponse = {
      id: user._id,
      username: user.username,
      email: user.email
    };

    res.json({
      message: 'Connexion réussie',
      user: userResponse,
      token
    });
  } catch (error) {
    res.status(500).json({ message: 'Erreur lors de la connexion' });
  }
});

module.exports = router;