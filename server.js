// ====== Import dependencies ======
const express = require('express');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const bcrypt = require('bcryptjs');

// ====== App setup ======
const app = express();
app.use(express.json());
app.use(cookieParser());

// ====== Sample user data ======
const users = [
  {
    id: 1,
    username: 'testuser',
    // Store hashed password for security
    password: bcrypt.hashSync('password123', 10)
  }
];

// ====== Secret Key for JWT ======
const SECRET_KEY = 'your_jwt_secret_key_here';

// ====== Login Route ======
app.post('/login', (req, res) => {
  const { username, password } = req.body;

  // Find user in the array
  const user = users.find(u => u.username === username);
  if (!user) {
    return res.status(401).json({ message: 'Invalid username or password' });
  }

  // Compare password with hashed version
  const isMatch = bcrypt.compareSync(password, user.password);
  if (!isMatch) {
    return res.status(401).json({ message: 'Invalid username or password' });
  }

  // Create JWT token
  const token = jwt.sign(
    { id: user.id, username: user.username },
    SECRET_KEY,
    { expiresIn: '1h' }
  );

  // Store token in HTTP-only cookie
  res.cookie('token', token, {
    httpOnly: true,  // prevents JavaScript access
    secure: false,   // set to true if using HTTPS
    maxAge: 3600000  // 1 hour
  });

  res.json({ message: 'Login successful!' });
});

// ====== Protected Profile Route ======
app.get('/profile', (req, res) => {
  const token = req.cookies.token;

  if (!token) {
    return res.status(401).json({ message: 'Unauthorized: No token found' });
  }

  try {
    const decoded = jwt.verify(token, SECRET_KEY);
    res.json({ message: 'Welcome to your profile!', user: decoded });
  } catch (err) {
    res.status(401).json({ message: 'Invalid or expired token' });
  }
});

// ====== Logout Route ======
app.post('/logout', (req, res) => {
  res.clearCookie('token');
  res.json({ message: 'Logged out successfully' });
});

// ====== Start Server ======
app.listen(3000, () => {
  console.log('✅ Server running on http://localhost:3000');
});
