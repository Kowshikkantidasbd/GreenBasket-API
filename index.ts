import { startServer } from './server.js';

startServer().catch((err) => {
  console.error('Failed to start GreenBasket backend server:', err);
  process.exit(1);
});
