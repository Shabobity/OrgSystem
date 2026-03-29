require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
app.use(express.json());
app.use(cors());

const JWT_SECRET = process.env.JWT_SECRET || 'change-this-secret-in-production';
const PORT = process.env.PORT || 3000;

mongoose
  .connect(process.env.MONGODB_URI || 'mongodb://localhost:27017/mda-shifts', {
    useNewUrlParser: true,
    useUnifiedTopology: true,
  })
  .then(() => console.log('Connected to MongoDB'));

// ─── User ───────────────────────────────────────────────────────────────────
const userSchema = new mongoose.Schema({
  email: { type: String, required: true, unique: true, lowercase: true, trim: true },
  password: { type: String, required: true, minlength: 6 },
});

userSchema.pre('save', async function (next) {
  if (!this.isModified('password')) return next();
  this.password = await bcrypt.hash(this.password, 10);
  next();
});

const User = mongoose.model('User', userSchema);

// ─── Shift (per user) ───────────────────────────────────────────────────────
const shiftSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  volunteerName: String,
  station: String,
  ambulanceType: String,
  startTime: Date,
  endTime: Date,
  hoursWorked: Number,
  earned: Number,
});

const Shift = mongoose.model('Shift', shiftSchema);

const BASE_WAGE = 35;

function verifyToken(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth || !auth.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Access denied. Sign in required.' });
  }
  const token = auth.slice(7);
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.userId = decoded.userId;
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired session. Please sign in again.' });
  }
}

// ─── Auth ───────────────────────────────────────────────────────────────────
app.post('/api/auth/register', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required.' });
    }
    if (password.length < 6) {
      return res.status(400).json({ error: 'Password must be at least 6 characters.' });
    }
    const existing = await User.findOne({ email: email.toLowerCase().trim() });
    if (existing) {
      return res.status(400).json({ error: 'An account with this email already exists.' });
    }
    const user = new User({ email, password });
    await user.save();
    const token = jwt.sign({ userId: user._id.toString() }, JWT_SECRET, { expiresIn: '30d' });
    res.status(201).json({
      token,
      user: { email: user.email },
    });
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required.' });
    }
    const user = await User.findOne({ email: email.toLowerCase().trim() });
    if (!user) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }
    const match = await bcrypt.compare(password, user.password);
    if (!match) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }
    const token = jwt.sign({ userId: user._id.toString() }, JWT_SECRET, { expiresIn: '30d' });
    res.json({
      token,
      user: { email: user.email },
    });
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

// ─── Shifts & stats (authenticated) ───────────────────────────────────────────
app.post('/api/shifts', verifyToken, async (req, res) => {
  try {
    const { volunteerName, station, ambulanceType, startTime, endTime } = req.body;

    const start = new Date(startTime);
    const end = new Date(endTime);

    const diffInMilliseconds = end - start;
    const hoursWorked = diffInMilliseconds / (1000 * 60 * 60);

    const isShabbat = start.getDay() === 5 || start.getDay() === 6;
    const payMultiplier = isShabbat ? 1.5 : 1;

    const earned = hoursWorked * BASE_WAGE * payMultiplier;

    const newShift = new Shift({
      userId: req.userId,
      volunteerName,
      station,
      ambulanceType,
      startTime,
      endTime,
      hoursWorked,
      earned,
    });

    await newShift.save();
    res.status(201).json(newShift);
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

app.get('/api/shifts', verifyToken, async (req, res) => {
  try {
    const shifts = await Shift.find({ userId: req.userId }).sort({ startTime: -1 });
    res.json(shifts);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.get('/api/stats', verifyToken, async (req, res) => {
  try {
    const shifts = await Shift.find({ userId: req.userId });

    let totalHours = 0;
    let totalEarned = 0;

    shifts.forEach((shift) => {
      totalHours += shift.hoursWorked || 0;
      totalEarned += shift.earned || 0;
    });

    res.json({
      totalHours: totalHours.toFixed(2),
      totalEarned: totalEarned.toFixed(2),
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
