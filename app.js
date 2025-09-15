const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
require('dotenv').config();

const app = express();
app.use(express.json());

// Simulation de base de données en mémoire
let users = [];
let nextId = 1;

// Middleware d'authentification
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ message: 'Token requis' });
  }

  jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
    if (err) {
      return res.status(403).json({ message: 'Token invalide' });
    }
    req.user = user;
    next();
  });
};

// Route d'inscription
app.post('/auth/register', async (req, res) => {
  try {
    const { username, email, password } = req.body;

    if (!username || !email || !password) {
      return res.status(400).json({ message: 'Tous les champs sont requis' });
    }

    // Vérifier si l'utilisateur existe déjà
    const userExists = users.find(u => u.email === email || u.username === username);
    if (userExists) {
      return res.status(400).json({ message: 'Utilisateur déjà existant' });
    }

    // Hacher le mot de passe
    const hashedPassword = await bcrypt.hash(password, 10);

    // Créer l'utilisateur
    const user = {
      id: nextId++,
      username,
      email,
      password: hashedPassword
    };

    users.push(user);

    // Générer le token JWT
    const token = jwt.sign(
      { userId: user.id, email: user.email },
      process.env.JWT_SECRET,
      { expiresIn: '24h' }
    );

    // Réponse (sans le mot de passe)
    const { password: _, ...userWithoutPassword } = user;
    res.status(201).json({
      message: 'Utilisateur créé avec succès',
      user: userWithoutPassword,
      token
    });

  } catch (error) {
    res.status(500).json({ message: 'Erreur serveur' });
  }
});

// Route de connexion
app.post('/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ message: 'Email et mot de passe requis' });
    }

    // Trouver l'utilisateur
    const user = users.find(u => u.email === email);
    if (!user) {
      return res.status(401).json({ message: 'Identifiants invalides' });
    }

    // Vérifier le mot de passe
    const validPassword = await bcrypt.compare(password, user.password);
    if (!validPassword) {
      return res.status(401).json({ message: 'Identifiants invalides' });
    }

    // Générer le token JWT
    const token = jwt.sign(
      { userId: user.id, email: user.email },
      process.env.JWT_SECRET,
      { expiresIn: '24h' }
    );

    // Réponse (sans le mot de passe)
    const { password: _, ...userWithoutPassword } = user;
    res.json({
      message: 'Connexion réussie',
      user: userWithoutPassword,
      token
    });

  } catch (error) {
    res.status(500).json({ message: 'Erreur serveur' });
  }
});

// Route protégée
app.get('/profile', authenticateToken, (req, res) => {
  const user = users.find(u => u.id === req.user.userId);
  if (!user) {
    return res.status(404).json({ message: 'Utilisateur non trouvé' });
  }
  
  const { password: _, ...userWithoutPassword } = user;
  res.json({ 
    message: 'Profil utilisateur', 
    user: userWithoutPassword 
  });
});

// Route racine pour tester que le serveur fonctionne
app.get('/', (req, res) => {
  res.json({ 
    message: 'API d\'authentification JWT fonctionnelle!',
    endpoints: {
      register: 'POST /auth/register',
      login: 'POST /auth/login',
      profile: 'GET /profile (protégé)'
    }
  });
});

const PORT = process.env.PORT || 3001;
app.listen(PORT, () => {
  console.log('\n');
  console.log(` Serveur démarré avec succès !`);
  console.log(` URL locale : http://localhost:${PORT}`);
  console.log('\n');
});