import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer as createViteServer } from 'vite';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const HOST = '0.0.0.0';
const ZIP_PATH = path.join(__dirname, 'dist-archive', 'FileGuard-FIM.zip');
const FLASK_DIR = path.join(__dirname, 'FileGuard-FIM');

async function startServer() {
  const app = express();

  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      authoritative_app: 'FileGuard-FIM/app.py (Python Flask)',
      expected_local_url: 'http://127.0.0.1:5000/',
      package_available: fs.existsSync(ZIP_PATH),
      flask_app_present: fs.existsSync(path.join(FLASK_DIR, 'app.py')),
    });
  });

  app.get('/api/download-package', (_req, res) => {
    if (!fs.existsSync(ZIP_PATH)) {
      res.status(404).json({ error: 'FileGuard-FIM.zip archive not found.' });
      return;
    }
    res.setHeader('Content-Disposition', 'attachment; filename="FileGuard-FIM.zip"');
    res.sendFile(ZIP_PATH);
  });

  const isProd = process.env.NODE_ENV === 'production';
  const distDir = path.join(__dirname, 'dist');

  if (isProd && fs.existsSync(distDir)) {
    app.use(express.static(distDir));
    app.get(/.*/, (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, HOST, () => {
    console.log(`FileGuard FIM preview portal running at http://127.0.0.1:${PORT}/`);
    console.log(`Authoritative Python Flask app: FileGuard-FIM/app.py (http://127.0.0.1:5000/)`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start preview portal:', err);
  process.exit(1);
});
