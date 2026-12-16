const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const { MongoClient, ServerApiVersion, ObjectId } = require('mongodb');
const admin = require('firebase-admin');
require('dotenv').config();
const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);

const app = express();
const port = process.env.PORT || 5000;

app.use(cors({ origin: process.env.CLIENT_URL ? process.env.CLIENT_URL.split(',') : true }));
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

const isValidId = (id) => ObjectId.isValid(id) && String(new ObjectId(id)) === id;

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
  const required = ['name', 'age', 'category', 'location', 'shortDescription', 'image'];
  for (const field of required) {
    if (partial && pet[field] === undefined) continue;
    if (!pet[field] || !String(pet[field]).trim()) return `${field} is required`;
  }
  return null;
};

const validateCampaign = (campaign, partial = false) => {
  const required = ['petName', 'petImage', 'maxAmount', 'lastDate', 'shortDescription'];
  for (const field of required) {
    if (partial && campaign[field] === undefined) continue;
    if (!campaign[field] || !String(campaign[field]).trim()) return `${field} is required`;
  }
  if (campaign.maxAmount !== undefined && (isNaN(campaign.maxAmount) || Number(campaign.maxAmount) <= 0)) {
    return 'maxAmount must be a positive number';
  }
  if (campaign.lastDate !== undefined && isNaN(new Date(campaign.lastDate))) {
    return 'lastDate is invalid';
  }
  return null;
};

const isCampaignOpen = (campaign) =>
  !campaign.paused &&
  campaign.donatedAmount < campaign.maxAmount &&
  new Date(campaign.lastDate) >= new Date(new Date().toDateString());

app.get('/', (req, res) => {
  res.send('PawHaven server is running');
});

// auth
app.post('/jwt', async (req, res) => {
  const { idToken } = req.body;
  if (!idToken) {
    return res.status(400).send({ message: 'idToken is required' });
  }
  try {
    const firebaseUser = await admin.auth().verifyIdToken(idToken);
    const email = firebaseUser.email;
    if (!email) {
      return res.status(400).send({ message: 'account has no email' });
    }

    let user = await userCollection.findOne({ email });
    if (!user) {
      user = {
        name: req.body.name || firebaseUser.name || email.split('@')[0],
        email,
        image: req.body.image || firebaseUser.picture || '',
        role: email === process.env.ADMIN_EMAIL ? 'admin' : 'user',
        banned: false,
        createdAt: new Date(),
      };
      const result = await userCollection.insertOne(user);
      user._id = result.insertedId;
    }
    if (user.banned) {
      return res.status(403).send({ message: 'your account has been banned' });
    }

    const token = jwt.sign({ email }, process.env.ACCESS_TOKEN_SECRET, { expiresIn: '7d' });
    res.send({ token, user });
  } catch (error) {
    res.status(401).send({ message: 'invalid firebase token' });
  }
});

// users
app.get('/users/me', verifyToken, (req, res) => {
  res.send(req.user);
});

app.patch('/users/me', verifyToken, async (req, res) => {
  const updated = pick(req.body, ['name', 'image', 'phone', 'address']);
  if (updated.name !== undefined && !updated.name.trim()) {
    return res.status(400).send({ message: 'name is required' });
  }
  await userCollection.updateOne({ email: req.user.email }, { $set: updated });
  const user = await userCollection.findOne({ email: req.user.email });
  res.send(user);
});

app.get('/users', verifyToken, verifyAdmin, async (req, res) => {
  const search = req.query.search || '';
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
  const result = await userCollection.updateOne({ _id: target._id }, { $set: { banned: !!req.body.banned } });
  res.send(result);
});

// pets
app.get('/pets', async (req, res) => {
  const { search = '', category = '' } = req.query;
  const page = Math.max(parseInt(req.query.page) || 0, 0);
  const limit = Math.min(parseInt(req.query.limit) || PAGE_SIZE, 50);

  const query = { adopted: false };
  if (search) query.name = { $regex: search.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), $options: 'i' };
  if (category && category !== 'All') query.category = category;

  const pets = await petCollection
    .find(query)
    .sort({ createdAt: -1 })
    .skip(page * limit)
    .limit(limit + 1)
    .toArray();

  const hasMore = pets.length > limit;
  res.send({ pets: pets.slice(0, limit), nextPage: hasMore ? page + 1 : null });
});

app.get('/pets/:id', checkId, async (req, res) => {
  const pet = await petCollection.findOne({ _id: new ObjectId(req.params.id) });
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
  const result = await petCollection.updateOne({ _id: pet._id }, { $set: { adopted: !!req.body.adopted } });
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
  if (!isValidId(petId || '')) {
    return res.status(400).send({ message: 'invalid pet id' });
  }
  if (!phone || !address) {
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
    phone,
    address,
    status: 'pending',
    createdAt: new Date(),
  };
  const result = await requestCollection.insertOne(request);
  res.send(result);
});

app.get('/my-requests', verifyToken, async (req, res) => {
  const result = await requestCollection.find({ userEmail: req.user.email }).sort({ createdAt: -1 }).toArray();
  res.send(result);
});

app.get('/received-requests', verifyToken, async (req, res) => {
  const result = await requestCollection.find({ ownerEmail: req.user.email }).sort({ createdAt: -1 }).toArray();
  res.send(result);
});

app.delete('/requests/:id', verifyToken, checkId, async (req, res) => {
  const request = await requestCollection.findOne({ _id: new ObjectId(req.params.id) });
  if (!request) {
    return res.status(404).send({ message: 'request not found' });
  }
  if (request.userEmail !== req.user.email) {
    return res.status(403).send({ message: 'forbidden access' });
  }
  if (request.status !== 'pending') {
    return res.status(400).send({ message: 'only pending requests can be cancelled' });
  }
  const result = await requestCollection.deleteOne({ _id: request._id });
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

  const result = await requestCollection.updateOne({ _id: request._id }, { $set: { status } });
  res.send(result);
});

// donation campaigns
app.get('/campaigns', async (req, res) => {
  const page = Math.max(parseInt(req.query.page) || 0, 0);
  const limit = Math.min(parseInt(req.query.limit) || PAGE_SIZE, 50);
  const campaigns = await campaignCollection
    .find()
    .sort({ createdAt: -1 })
    .skip(page * limit)
    .limit(limit + 1)
    .toArray();
  const hasMore = campaigns.length > limit;
  res.send({ campaigns: campaigns.slice(0, limit), nextPage: hasMore ? page + 1 : null });
});

app.get('/campaigns/:id', checkId, async (req, res) => {
  const campaign = await campaignCollection.findOne({ _id: new ObjectId(req.params.id) });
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
  const result = await campaignCollection.updateOne({ _id: campaign._id }, { $set: { paused: !!req.body.paused } });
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
    .find({ campaignId: req.params.id }, { projection: { donorName: 1, donorEmail: 1, amount: 1, createdAt: 1 } })
    .sort({ createdAt: -1 })
    .toArray();
  res.send(donors);
});

// payments & donations
app.post('/create-payment-intent', verifyToken, async (req, res) => {
  const { campaignId } = req.body;
  const amount = Number(req.body.amount);
  if (!isValidId(campaignId || '')) {
    return res.status(400).send({ message: 'invalid campaign id' });
  }
  if (!Number.isInteger(amount) || amount < 100) {
    return res.status(400).send({ message: 'minimum donation is 100 BDT' });
  }
  const campaign = await campaignCollection.findOne({ _id: new ObjectId(campaignId) });
  if (!campaign || !isCampaignOpen(campaign)) {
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
  if (!paymentIntentId) {
    return res.status(400).send({ message: 'paymentIntentId is required' });
  }
  const already = await donationCollection.findOne({ paymentIntentId });
  if (already) {
    return res.send(already);
  }

  let paymentIntent;
  try {
    paymentIntent = await stripe.paymentIntents.retrieve(paymentIntentId);
  } catch (error) {
    return res.status(400).send({ message: 'invalid payment' });
  }
  if (paymentIntent.status !== 'succeeded' || paymentIntent.metadata.email !== req.user.email) {
    return res.status(400).send({ message: 'payment not completed' });
  }

  const campaignId = paymentIntent.metadata.campaignId;
  const amount = paymentIntent.amount / 100;
  const campaign = await campaignCollection.findOne({ _id: new ObjectId(campaignId) });
  if (!campaign) {
    return res.status(404).send({ message: 'campaign not found' });
  }

  const donation = {
    campaignId,
    petName: campaign.petName,
    petImage: campaign.petImage,
    campaignOwner: campaign.createdBy,
    donorName: req.user.name,
    donorEmail: req.user.email,
    amount,
    paymentIntentId,
    createdAt: new Date(),
  };
  try {
    await donationCollection.insertOne(donation);
  } catch (error) {
    if (error.code === 11000) {
      return res.send(await donationCollection.findOne({ paymentIntentId }));
    }
    throw error;
  }
  await campaignCollection.updateOne({ _id: campaign._id }, { $inc: { donatedAmount: amount } });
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
  try {
    await stripe.refunds.create({ payment_intent: donation.paymentIntentId });
  } catch (error) {
    return res.status(400).send({ message: error.message });
  }
  await donationCollection.deleteOne({ _id: donation._id });
  await campaignCollection.updateOne(
    { _id: new ObjectId(donation.campaignId) },
    { $inc: { donatedAmount: -donation.amount } }
  );
  res.send({ message: 'donation refunded' });
});

// reports
app.get('/admin/stats', verifyToken, verifyAdmin, async (req, res) => {
  const [users, admins, banned, pets, adoptedPets, campaigns, requests, donationTotals, petsByCategory, monthlyDonations] =
    await Promise.all([
      userCollection.countDocuments(),
      userCollection.countDocuments({ role: 'admin' }),
      userCollection.countDocuments({ banned: true }),
      petCollection.countDocuments(),
      petCollection.countDocuments({ adopted: true }),
      campaignCollection.countDocuments(),
      requestCollection.aggregate([{ $group: { _id: '$status', count: { $sum: 1 } } }]).toArray(),
      donationCollection.aggregate([{ $group: { _id: null, total: { $sum: '$amount' }, count: { $sum: 1 } } }]).toArray(),
      petCollection.aggregate([{ $group: { _id: '$category', count: { $sum: 1 } } }, { $sort: { count: -1 } }]).toArray(),
      donationCollection
        .aggregate([
          { $group: { _id: { $dateToString: { format: '%Y-%m', date: '$createdAt' } }, total: { $sum: '$amount' } } },
          { $sort: { _id: 1 } },
          { $limit: 12 },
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

client
  .connect()
  .then(() => {
    userCollection.createIndex({ email: 1 }, { unique: true });
    donationCollection.createIndex({ paymentIntentId: 1 }, { unique: true });
  })
  .catch(console.error);

if (require.main === module) {
  app.listen(port, () => {
    console.log(`PawHaven server running on port ${port}`);
  });
}

module.exports = app;
