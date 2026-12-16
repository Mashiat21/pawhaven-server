const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const { MongoClient, ServerApiVersion, ObjectId } = require('mongodb');
const admin = require('firebase-admin');
require('dotenv').config();
const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);

const app = express();
const port = process.env.PORT || 5000;

const allowedOrigins = process.env.CLIENT_URL
  ? process.env.CLIENT_URL.split(',').map((url) => url.trim()).filter(Boolean)
  : true;
app.use(cors({ origin: allowedOrigins }));
app.use(express.json({ limit: '5mb' }));

if (!admin.apps.length) {
  admin.initializeApp({ projectId: process.env.FIREBASE_PROJECT_ID });
}

const client = new MongoClient(process.env.DB_URI, {
  serverApi: {
    version: ServerApiVersion.v1,
    strict: true,
    deprecationErrors: true,
  },
});

const db = client.db(process.env.DB_NAME || 'PawHavenDb');
const userCollection = db.collection('users');
const petCollection = db.collection('pets');
const campaignCollection = db.collection('campaigns');
const requestCollection = db.collection('requests');
const donationCollection = db.collection('donations');

const PAGE_SIZE = 6;
const MAX_IMAGE_LENGTH = 3_000_000;

const isValidId = (id) => typeof id === 'string' && ObjectId.isValid(id) && String(new ObjectId(id)) === id;

const isText = (value, max = 5000) => typeof value === 'string' && value.trim().length > 0 && value.length <= max;

const queryText = (value) => (typeof value === 'string' ? value.trim() : '');

const escapeRegex = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

const getPaging = (query) => {
  const page = Math.max(parseInt(query.page) || 0, 0);
  const limit = Math.min(Math.max(parseInt(query.limit) || PAGE_SIZE, 1), 50);
  return { page, limit };
};

const todayInDhaka = () => new Date().toLocaleDateString('en-CA', { timeZone: 'Asia/Dhaka' });

const verifyToken = async (req, res, next) => {
  const authHeader = req.headers.authorization;
  if (!authHeader) {
    return res.status(401).send({ message: 'unauthorized access' });
  }
  let decoded;
  try {
    decoded = jwt.verify(authHeader.split(' ')[1], process.env.ACCESS_TOKEN_SECRET);
  } catch (err) {
    return res.status(401).send({ message: 'unauthorized access' });
  }
  const user = await userCollection.findOne({ email: decoded.email });
  if (!user) {
    return res.status(401).send({ message: 'unauthorized access' });
  }
  if (user.banned) {
    return res.status(403).send({ message: 'your account has been banned' });
  }
  req.user = user;
  next();
};

const verifyAdmin = (req, res, next) => {
  if (req.user?.role !== 'admin') {
    return res.status(403).send({ message: 'forbidden access' });
  }
  next();
};

const checkId = (req, res, next) => {
  if (!isValidId(req.params.id)) {
    return res.status(400).send({ message: 'invalid id' });
  }
  next();
};

const canManage = (req, ownerEmail) => req.user.role === 'admin' || req.user.email === ownerEmail;

const pick = (body, fields) => {
  const result = {};
  fields.forEach((field) => {
    if (body[field] !== undefined) result[field] = body[field];
  });
  return result;
};

const validatePet = (pet, partial = false) => {
  const fields = { name: 100, age: 50, category: 50, location: 200, shortDescription: 300, image: MAX_IMAGE_LENGTH };
  for (const [field, max] of Object.entries(fields)) {
    if (partial && pet[field] === undefined) continue;
    if (!isText(pet[field], max)) return `${field} is required`;
  }
  if (pet.longDescription !== undefined && typeof pet.longDescription !== 'string') {
    return 'longDescription is invalid';
  }
  return null;
};

const validateCampaign = (campaign, partial = false) => {
  const fields = { petName: 100, petImage: MAX_IMAGE_LENGTH, shortDescription: 300 };
  for (const [field, max] of Object.entries(fields)) {
    if (partial && campaign[field] === undefined) continue;
    if (!isText(campaign[field], max)) return `${field} is required`;
  }
  if (!partial || campaign.maxAmount !== undefined) {
    const amount = Number(campaign.maxAmount);
    if (!Number.isInteger(amount) || amount < 100) return 'maxAmount must be a whole number of at least 100';
  }
  if (!partial || campaign.lastDate !== undefined) {
    if (typeof campaign.lastDate !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(campaign.lastDate)) {
      return 'lastDate is invalid';
    }
    if (campaign.lastDate < todayInDhaka()) return 'last date cannot be in the past';
  }
  if (campaign.longDescription !== undefined && typeof campaign.longDescription !== 'string') {
    return 'longDescription is invalid';
  }
  return null;
};

const isCampaignOpen = (campaign) =>
  !campaign.paused &&
  campaign.donatedAmount < campaign.maxAmount &&
  String(campaign.lastDate).slice(0, 10) >= todayInDhaka();

app.get('/', (req, res) => {
  res.send('PawHaven server is running');
});

// auth
app.post('/jwt', async (req, res) => {
  const { idToken } = req.body;
  if (typeof idToken !== 'string' || !idToken) {
    return res.status(400).send({ message: 'idToken is required' });
  }
  let firebaseUser;
  try {
    firebaseUser = await admin.auth().verifyIdToken(idToken);
  } catch (error) {
    return res.status(401).send({ message: 'invalid firebase token' });
  }
  const email = firebaseUser.email;
  if (!email) {
    return res.status(400).send({ message: 'account has no email' });
  }
  const isAdminEmail = email === process.env.ADMIN_EMAIL && firebaseUser.email_verified === true;

  let user = await userCollection.findOne({ email });
  if (!user) {
    user = {
      name: (isText(req.body.name, 100) && req.body.name) || firebaseUser.name || email.split('@')[0],
      email,
      image: (isText(req.body.image, MAX_IMAGE_LENGTH) && req.body.image) || firebaseUser.picture || '',
      role: isAdminEmail ? 'admin' : 'user',
      banned: false,
      createdAt: new Date(),
    };
    const result = await userCollection.insertOne(user);
    user._id = result.insertedId;
  } else if (isAdminEmail && user.role !== 'admin') {
    await userCollection.updateOne({ _id: user._id }, { $set: { role: 'admin' } });
    user.role = 'admin';
  }
  if (user.banned) {
    return res.status(403).send({ message: 'your account has been banned' });
  }

  const token = jwt.sign({ email }, process.env.ACCESS_TOKEN_SECRET, { expiresIn: '7d' });
  res.send({ token, user });
});

// users
app.get('/users/me', verifyToken, (req, res) => {
  res.send(req.user);
});

app.patch('/users/me', verifyToken, async (req, res) => {
  const updated = pick(req.body, ['name', 'image', 'phone', 'address']);
  if (updated.name !== undefined && !isText(updated.name, 100)) {
    return res.status(400).send({ message: 'name is required' });
  }
  for (const field of ['image', 'phone', 'address']) {
    if (updated[field] !== undefined && typeof updated[field] !== 'string') {
      return res.status(400).send({ message: `${field} is invalid` });
    }
  }
  if (updated.image && updated.image.length > MAX_IMAGE_LENGTH) {
    return res.status(400).send({ message: 'image is too large' });
  }
  await userCollection.updateOne({ email: req.user.email }, { $set: updated });
  const user = await userCollection.findOne({ email: req.user.email });
  res.send(user);
});

app.get('/users', verifyToken, verifyAdmin, async (req, res) => {
  const search = escapeRegex(queryText(req.query.search));
  const query = search
    ? { $or: [{ name: { $regex: search, $options: 'i' } }, { email: { $regex: search, $options: 'i' } }] }
    : {};
  const result = await userCollection.find(query).sort({ createdAt: -1 }).toArray();
  res.send(result);
});

app.patch('/users/:id/role', verifyToken, verifyAdmin, checkId, async (req, res) => {
  const { role } = req.body;
  if (!['user', 'admin'].includes(role)) {
    return res.status(400).send({ message: 'invalid role' });
  }
  const target = await userCollection.findOne({ _id: new ObjectId(req.params.id) });
  if (!target) {
    return res.status(404).send({ message: 'user not found' });
  }
  if (target.email === req.user.email) {
    return res.status(400).send({ message: 'you cannot change your own role' });
  }
  const result = await userCollection.updateOne({ _id: target._id }, { $set: { role } });
  res.send(result);
});

app.patch('/users/:id/ban', verifyToken, verifyAdmin, checkId, async (req, res) => {
  const target = await userCollection.findOne({ _id: new ObjectId(req.params.id) });
  if (!target) {
    return res.status(404).send({ message: 'user not found' });
  }
  if (target.email === req.user.email) {
    return res.status(400).send({ message: 'you cannot ban yourself' });
  }
  const banned = req.body.banned === true;
  const result = await userCollection.updateOne({ _id: target._id }, { $set: { banned } });
  if (banned) {
    await campaignCollection.updateMany({ createdBy: target.email }, { $set: { paused: true } });
  }
  res.send(result);
});

// pets
app.get('/pets', async (req, res) => {
  const search = queryText(req.query.search);
  const category = queryText(req.query.category);
  const { page, limit } = getPaging(req.query);

  const bannedUsers = await userCollection.find({ banned: true }, { projection: { email: 1 } }).toArray();
  const bannedEmails = bannedUsers.map((u) => u.email);
  const query = { adopted: false, addedBy: { $nin: bannedEmails } };
  if (search) query.name = { $regex: escapeRegex(search), $options: 'i' };
  if (category && category !== 'All') query.category = category;

  const pets = await petCollection
    .find(query, { projection: { addedBy: 0 } })
    .sort({ createdAt: -1 })
    .skip(page * limit)
    .limit(limit + 1)
    .toArray();

  const hasMore = pets.length > limit;
  res.send({ pets: pets.slice(0, limit), nextPage: hasMore ? page + 1 : null });
});

app.get('/pets/:id', checkId, async (req, res) => {
  const pet = await petCollection.findOne({ _id: new ObjectId(req.params.id) }, { projection: { addedBy: 0 } });
  if (!pet) {
    return res.status(404).send({ message: 'pet not found' });
  }
  res.send(pet);
});

app.get('/my-pets', verifyToken, async (req, res) => {
  const result = await petCollection.find({ addedBy: req.user.email }).sort({ createdAt: -1 }).toArray();
  res.send(result);
});

app.get('/all-pets', verifyToken, verifyAdmin, async (req, res) => {
  const result = await petCollection.find().sort({ createdAt: -1 }).toArray();
  res.send(result);
});

app.post('/pets', verifyToken, async (req, res) => {
  const pet = pick(req.body, ['name', 'age', 'category', 'location', 'shortDescription', 'longDescription', 'image']);
  const error = validatePet(pet);
  if (error) {
    return res.status(400).send({ message: error });
  }
  const newPet = {
    ...pet,
    adopted: false,
    addedBy: req.user.email,
    ownerId: String(req.user._id),
    ownerName: req.user.name,
    createdAt: new Date(),
  };
  const result = await petCollection.insertOne(newPet);
  res.send(result);
});

app.put('/pets/:id', verifyToken, checkId, async (req, res) => {
  const pet = await petCollection.findOne({ _id: new ObjectId(req.params.id) });
  if (!pet) {
    return res.status(404).send({ message: 'pet not found' });
  }
  if (!canManage(req, pet.addedBy)) {
    return res.status(403).send({ message: 'forbidden access' });
  }
  const updated = pick(req.body, ['name', 'age', 'category', 'location', 'shortDescription', 'longDescription', 'image']);
  const error = validatePet(updated, true);
  if (error) {
    return res.status(400).send({ message: error });
  }
  const result = await petCollection.updateOne({ _id: pet._id }, { $set: updated });
  if (updated.name || updated.image) {
    await requestCollection.updateMany(
      { petId: req.params.id },
      { $set: { petName: updated.name || pet.name, petImage: updated.image || pet.image } }
    );
  }
  res.send(result);
});

app.patch('/pets/:id/status', verifyToken, checkId, async (req, res) => {
  const pet = await petCollection.findOne({ _id: new ObjectId(req.params.id) });
  if (!pet) {
    return res.status(404).send({ message: 'pet not found' });
  }
  if (!canManage(req, pet.addedBy)) {
    return res.status(403).send({ message: 'forbidden access' });
  }
  const adopted = req.body.adopted === true;
  if (!adopted) {
    const accepted = await requestCollection.findOne({ petId: req.params.id, status: 'accepted' });
    if (accepted) {
      return res.status(400).send({ message: `this pet was adopted by ${accepted.userName}` });
    }
  }
  const result = await petCollection.updateOne({ _id: pet._id }, { $set: { adopted } });
  if (adopted) {
    await requestCollection.updateMany({ petId: req.params.id, status: 'pending' }, { $set: { status: 'rejected' } });
  }
  res.send(result);
});

app.delete('/pets/:id', verifyToken, checkId, async (req, res) => {
  const pet = await petCollection.findOne({ _id: new ObjectId(req.params.id) });
  if (!pet) {
    return res.status(404).send({ message: 'pet not found' });
  }
  if (!canManage(req, pet.addedBy)) {
    return res.status(403).send({ message: 'forbidden access' });
  }
  const result = await petCollection.deleteOne({ _id: pet._id });
  await requestCollection.deleteMany({ petId: req.params.id, status: 'pending' });
  res.send(result);
});

// adoption requests
app.post('/requests', verifyToken, async (req, res) => {
  const { petId, phone, address } = req.body;
  if (!isValidId(petId)) {
    return res.status(400).send({ message: 'invalid pet id' });
  }
  if (!isText(phone, 20) || !isText(address, 300)) {
    return res.status(400).send({ message: 'phone and address are required' });
  }
  const pet = await petCollection.findOne({ _id: new ObjectId(petId) });
  if (!pet || pet.adopted) {
    return res.status(400).send({ message: 'this pet is not available for adoption' });
  }
  if (pet.addedBy === req.user.email) {
    return res.status(400).send({ message: 'you cannot adopt your own pet' });
  }
  const exists = await requestCollection.findOne({ petId, userEmail: req.user.email, status: 'pending' });
  if (exists) {
    return res.status(400).send({ message: 'you already requested this pet' });
  }

  const request = {
    petId,
    petName: pet.name,
    petImage: pet.image,
    ownerEmail: pet.addedBy,
    userName: req.user.name,
    userEmail: req.user.email,
    phone: phone.trim(),
    address: address.trim(),
    status: 'pending',
    createdAt: new Date(),
  };
  const result = await requestCollection.insertOne(request);
  res.send(result);
});

app.get('/my-requests', verifyToken, async (req, res) => {
  const result = await requestCollection
    .find({ userEmail: req.user.email }, { projection: { ownerEmail: 0 } })
    .sort({ createdAt: -1 })
    .toArray();
  res.send(result);
});

app.get('/received-requests', verifyToken, async (req, res) => {
  const result = await requestCollection.find({ ownerEmail: req.user.email }).sort({ createdAt: -1 }).toArray();
  res.send(result);
});

app.delete('/requests/:id', verifyToken, checkId, async (req, res) => {
  const result = await requestCollection.deleteOne({
    _id: new ObjectId(req.params.id),
    userEmail: req.user.email,
    status: 'pending',
  });
  if (result.deletedCount === 0) {
    return res.status(400).send({ message: 'only your pending requests can be cancelled' });
  }
  res.send(result);
});

app.patch('/requests/:id', verifyToken, checkId, async (req, res) => {
  const { status } = req.body;
  if (!['accepted', 'rejected'].includes(status)) {
    return res.status(400).send({ message: 'invalid status' });
  }
  const request = await requestCollection.findOne({ _id: new ObjectId(req.params.id) });
  if (!request) {
    return res.status(404).send({ message: 'request not found' });
  }
  if (!canManage(req, request.ownerEmail)) {
    return res.status(403).send({ message: 'forbidden access' });
  }
  if (request.status !== 'pending') {
    return res.status(400).send({ message: 'request already handled' });
  }

  if (status === 'accepted') {
    const pet = await petCollection.findOneAndUpdate(
      { _id: new ObjectId(request.petId), adopted: false },
      { $set: { adopted: true } }
    );
    if (!pet) {
      return res.status(400).send({ message: 'this pet is already adopted' });
    }
    await requestCollection.updateMany(
      { petId: request.petId, status: 'pending', _id: { $ne: request._id } },
      { $set: { status: 'rejected' } }
    );
  }

  const result = await requestCollection.updateOne({ _id: request._id, status: 'pending' }, { $set: { status } });
  res.send(result);
});

// donation campaigns
app.get('/campaigns', async (req, res) => {
  const { page, limit } = getPaging(req.query);
  const campaigns = await campaignCollection
    .find({}, { projection: { createdBy: 0 } })
    .sort({ createdAt: -1 })
    .skip(page * limit)
    .limit(limit + 1)
    .toArray();
  const hasMore = campaigns.length > limit;
  res.send({ campaigns: campaigns.slice(0, limit), nextPage: hasMore ? page + 1 : null });
});

app.get('/campaigns/:id', checkId, async (req, res) => {
  const campaign = await campaignCollection.findOne(
    { _id: new ObjectId(req.params.id) },
    { projection: { createdBy: 0 } }
  );
  if (!campaign) {
    return res.status(404).send({ message: 'campaign not found' });
  }
  res.send(campaign);
});

app.get('/my-campaigns', verifyToken, async (req, res) => {
  const result = await campaignCollection.find({ createdBy: req.user.email }).sort({ createdAt: -1 }).toArray();
  res.send(result);
});

app.get('/all-campaigns', verifyToken, verifyAdmin, async (req, res) => {
  const result = await campaignCollection.find().sort({ createdAt: -1 }).toArray();
  res.send(result);
});

app.post('/campaigns', verifyToken, async (req, res) => {
  const campaign = pick(req.body, ['petName', 'petImage', 'maxAmount', 'lastDate', 'shortDescription', 'longDescription']);
  const error = validateCampaign(campaign);
  if (error) {
    return res.status(400).send({ message: error });
  }
  const newCampaign = {
    ...campaign,
    maxAmount: Number(campaign.maxAmount),
    donatedAmount: 0,
    paused: false,
    createdBy: req.user.email,
    ownerId: String(req.user._id),
    creatorName: req.user.name,
    createdAt: new Date(),
  };
  const result = await campaignCollection.insertOne(newCampaign);
  res.send(result);
});

app.put('/campaigns/:id', verifyToken, checkId, async (req, res) => {
  const campaign = await campaignCollection.findOne({ _id: new ObjectId(req.params.id) });
  if (!campaign) {
    return res.status(404).send({ message: 'campaign not found' });
  }
  if (!canManage(req, campaign.createdBy)) {
    return res.status(403).send({ message: 'forbidden access' });
  }
  const updated = pick(req.body, ['petName', 'petImage', 'maxAmount', 'lastDate', 'shortDescription', 'longDescription']);
  if (updated.lastDate === String(campaign.lastDate).slice(0, 10)) {
    delete updated.lastDate;
  }
  const error = validateCampaign(updated, true);
  if (error) {
    return res.status(400).send({ message: error });
  }
  if (updated.maxAmount !== undefined) {
    updated.maxAmount = Number(updated.maxAmount);
    if (updated.maxAmount < campaign.donatedAmount) {
      return res.status(400).send({ message: 'goal cannot be less than the amount already raised' });
    }
  }
  const result = await campaignCollection.updateOne({ _id: campaign._id }, { $set: updated });
  res.send(result);
});

app.patch('/campaigns/:id/pause', verifyToken, checkId, async (req, res) => {
  const campaign = await campaignCollection.findOne({ _id: new ObjectId(req.params.id) });
  if (!campaign) {
    return res.status(404).send({ message: 'campaign not found' });
  }
  if (!canManage(req, campaign.createdBy)) {
    return res.status(403).send({ message: 'forbidden access' });
  }
  const result = await campaignCollection.updateOne(
    { _id: campaign._id },
    { $set: { paused: req.body.paused === true } }
  );
  res.send(result);
});

app.delete('/campaigns/:id', verifyToken, verifyAdmin, checkId, async (req, res) => {
  const result = await campaignCollection.deleteOne({ _id: new ObjectId(req.params.id) });
  res.send(result);
});

app.get('/campaigns/:id/donors', verifyToken, checkId, async (req, res) => {
  const campaign = await campaignCollection.findOne({ _id: new ObjectId(req.params.id) });
  if (!campaign) {
    return res.status(404).send({ message: 'campaign not found' });
  }
  if (!canManage(req, campaign.createdBy)) {
    return res.status(403).send({ message: 'forbidden access' });
  }
  const donors = await donationCollection
    .find(
      { campaignId: req.params.id, status: { $ne: 'refunded' } },
      { projection: { donorName: 1, donorEmail: 1, amount: 1, createdAt: 1 } }
    )
    .sort({ createdAt: -1 })
    .toArray();
  res.send(donors);
});

// payments & donations
app.post('/create-payment-intent', verifyToken, async (req, res) => {
  const { campaignId } = req.body;
  const amount = Number(req.body.amount);
  if (!isValidId(campaignId)) {
    return res.status(400).send({ message: 'invalid campaign id' });
  }
  if (!Number.isInteger(amount) || amount < 100) {
    return res.status(400).send({ message: 'minimum donation is 100 BDT' });
  }
  const campaign = await campaignCollection.findOne({ _id: new ObjectId(campaignId) });
  if (!campaign || !isCampaignOpen(campaign)) {
    return res.status(400).send({ message: 'this campaign is not accepting donations' });
  }
  const creator = await userCollection.findOne({ email: campaign.createdBy });
  if (creator?.banned) {
    return res.status(400).send({ message: 'this campaign is not accepting donations' });
  }
  if (campaign.donatedAmount + amount > campaign.maxAmount) {
    return res.status(400).send({ message: `you can donate at most ${campaign.maxAmount - campaign.donatedAmount} BDT` });
  }

  try {
    const paymentIntent = await stripe.paymentIntents.create({
      amount: amount * 100,
      currency: 'bdt',
      payment_method_types: ['card'],
      metadata: { campaignId, email: req.user.email },
    });
    res.send({ clientSecret: paymentIntent.client_secret });
  } catch (error) {
    res.status(500).send({ message: error.message });
  }
});

app.post('/donations', verifyToken, async (req, res) => {
  const { paymentIntentId } = req.body;
  if (typeof paymentIntentId !== 'string' || !/^pi_[A-Za-z0-9_]+$/.test(paymentIntentId)) {
    return res.status(400).send({ message: 'invalid payment' });
  }
  const already = await donationCollection.findOne({ paymentIntentId });
  if (already) {
    if (already.donorEmail !== req.user.email) {
      return res.status(400).send({ message: 'invalid payment' });
    }
    return res.send(already);
  }

  let paymentIntent;
  try {
    paymentIntent = await stripe.paymentIntents.retrieve(paymentIntentId, { expand: ['latest_charge'] });
  } catch (error) {
    return res.status(400).send({ message: 'invalid payment' });
  }
  if (paymentIntent.status !== 'succeeded' || paymentIntent.metadata.email !== req.user.email) {
    return res.status(400).send({ message: 'payment not completed' });
  }
  if (paymentIntent.latest_charge?.amount_refunded > 0) {
    return res.status(400).send({ message: 'this payment was refunded' });
  }

  const campaignId = paymentIntent.metadata.campaignId;
  const amount = paymentIntent.amount / 100;
  const campaign = isValidId(campaignId) ? await campaignCollection.findOne({ _id: new ObjectId(campaignId) }) : null;

  const donation = {
    campaignId,
    petName: campaign?.petName || 'Removed campaign',
    petImage: campaign?.petImage || '',
    campaignOwner: campaign?.createdBy || '',
    donorName: req.user.name,
    donorEmail: req.user.email,
    amount,
    paymentIntentId,
    status: 'completed',
    createdAt: new Date(),
  };
  try {
    const result = await donationCollection.insertOne(donation);
    donation._id = result.insertedId;
  } catch (error) {
    if (error.code === 11000) {
      return res.send(await donationCollection.findOne({ paymentIntentId }));
    }
    throw error;
  }

  const counted = campaign
    ? await campaignCollection.updateOne(
        {
          _id: campaign._id,
          paused: false,
          $expr: { $lte: [{ $add: ['$donatedAmount', amount] }, '$maxAmount'] },
        },
        { $inc: { donatedAmount: amount } }
      )
    : { matchedCount: 0 };

  if (counted.matchedCount === 0) {
    await stripe.refunds.create({ payment_intent: paymentIntentId });
    await donationCollection.updateOne({ _id: donation._id }, { $set: { status: 'refunded', refundedAt: new Date() } });
    return res.status(400).send({ message: 'this campaign can no longer accept your donation, so it was refunded' });
  }

  res.send(donation);
});

app.get('/my-donations', verifyToken, async (req, res) => {
  const result = await donationCollection.find({ donorEmail: req.user.email }).sort({ createdAt: -1 }).toArray();
  res.send(result);
});

app.get('/donations', verifyToken, verifyAdmin, async (req, res) => {
  const result = await donationCollection.find().sort({ createdAt: -1 }).toArray();
  res.send(result);
});

app.post('/donations/:id/refund', verifyToken, checkId, async (req, res) => {
  const donation = await donationCollection.findOne({ _id: new ObjectId(req.params.id) });
  if (!donation) {
    return res.status(404).send({ message: 'donation not found' });
  }
  if (donation.donorEmail !== req.user.email && req.user.role !== 'admin') {
    return res.status(403).send({ message: 'forbidden access' });
  }

  const claimed = await donationCollection.findOneAndUpdate(
    { _id: donation._id, status: { $nin: ['refunded', 'refunding'] } },
    { $set: { status: 'refunding' } }
  );
  if (!claimed) {
    return res.status(400).send({ message: 'this donation was already refunded' });
  }

  try {
    await stripe.refunds.create({ payment_intent: donation.paymentIntentId });
  } catch (error) {
    await donationCollection.updateOne({ _id: donation._id }, { $set: { status: 'completed' } });
    return res.status(400).send({ message: error.message });
  }

  await donationCollection.updateOne({ _id: donation._id }, { $set: { status: 'refunded', refundedAt: new Date() } });
  if (isValidId(donation.campaignId)) {
    await campaignCollection.updateOne(
      { _id: new ObjectId(donation.campaignId) },
      { $inc: { donatedAmount: -donation.amount } }
    );
  }
  res.send({ message: 'donation refunded' });
});

// reports
app.get('/admin/stats', verifyToken, verifyAdmin, async (req, res) => {
  const paid = { $match: { status: { $ne: 'refunded' } } };
  const [users, admins, banned, pets, adoptedPets, campaigns, requests, donationTotals, petsByCategory, monthlyDonations] =
    await Promise.all([
      userCollection.countDocuments(),
      userCollection.countDocuments({ role: 'admin' }),
      userCollection.countDocuments({ banned: true }),
      petCollection.countDocuments(),
      petCollection.countDocuments({ adopted: true }),
      campaignCollection.countDocuments(),
      requestCollection.aggregate([{ $group: { _id: '$status', count: { $sum: 1 } } }]).toArray(),
      donationCollection
        .aggregate([paid, { $group: { _id: null, total: { $sum: '$amount' }, count: { $sum: 1 } } }])
        .toArray(),
      petCollection.aggregate([{ $group: { _id: '$category', count: { $sum: 1 } } }, { $sort: { count: -1 } }]).toArray(),
      donationCollection
        .aggregate([
          paid,
          {
            $group: {
              _id: { $dateToString: { format: '%Y-%m', date: '$createdAt', timezone: 'Asia/Dhaka' } },
              total: { $sum: '$amount' },
            },
          },
          { $sort: { _id: -1 } },
          { $limit: 12 },
          { $sort: { _id: 1 } },
        ])
        .toArray(),
    ]);

  const requestStats = { pending: 0, accepted: 0, rejected: 0 };
  requests.forEach((r) => (requestStats[r._id] = r.count));

  res.send({
    users,
    admins,
    banned,
    pets,
    adoptedPets,
    availablePets: pets - adoptedPets,
    campaigns,
    requests: requestStats,
    totalDonations: donationTotals[0]?.total || 0,
    donationCount: donationTotals[0]?.count || 0,
    petsByCategory: petsByCategory.map((c) => ({ category: c._id, count: c.count })),
    monthlyDonations: monthlyDonations.map((m) => ({ month: m._id, total: m.total })),
  });
});

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).send({ message: 'something went wrong' });
});

Promise.all([
  userCollection.createIndex({ email: 1 }, { unique: true }),
  donationCollection.createIndex({ paymentIntentId: 1 }, { unique: true }),
]).catch((error) => console.error('index setup failed:', error.message));

if (require.main === module) {
  app.listen(port, () => {
    console.log(`PawHaven server running on port ${port}`);
  });
}

module.exports = app;
