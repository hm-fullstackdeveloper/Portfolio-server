
import express from 'express';
import { MongoClient } from 'mongodb';
import dotenv from 'dotenv';

dotenv.config();

const app = express();
const port = process.env.PORT || 8000;
const uri = process.env.MONGODB_URI;

if (!uri) {
  throw new Error('MONGODB_URI is missing from .env file');
}

const client = new MongoClient(uri);

export async function connectToMongoDB() {
  try {
    await client.connect();
    console.log('Successfully connected to MongoDB!');

    return client;
  } catch (err) {
    console.error('MongoDB connection failed:', err);
    throw err;
  }
}

// Middleware
app.use(express.json());

// Home Route
app.get('/', (req, res) => {
  res.send('Tariqul Portfolio Server is Running!');
});

// API Route
app.get('/api', (req, res) => {
  res.send('Hello from the API!');
});

// Start Server
async function startServer() {
  try {
    await connectToMongoDB();

    app.listen(port, () => {
      console.log(`Portfolio Server running on port ${port}`);
    });
  } catch (error) {
    console.error('Server startup failed:', error.message);
    process.exit(1);
  }
}

startServer();

export default app;
