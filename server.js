// npm init -y && npm install jsonwebtoken bcryptjs
// node server.js

const http = require('http');
const fs = require('fs');
const path = require('path');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');

const PORT = 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'b3db8a49-9407-42f0-9a25-c6ee3a7bc3be-kanban-2026';
const DATA_DIR = path.join(__dirname, 'data');
const USERS_FILE = path.join(DATA_DIR, 'users.json');
const TASKS_FILE = path.join(DATA_DIR, 'tasks.json');

// Ensure directories and files exist synchronously on startup
if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}
if (!fs.existsSync(USERS_FILE)) {
  fs.writeFileSync(USERS_FILE, JSON.stringify([]));
}
if (!fs.existsSync(TASKS_FILE)) {
  fs.writeFileSync(TASKS_FILE, JSON.stringify([]));
}

// Basic async read/write to avoid holding event loop
const readJson = async (file) => {
  const data = await fs.promises.readFile(file, 'utf8');
  return JSON.parse(data);
};

// Implement basic queue for writes to prevent concurrency corruption
let isWriting = false;
const writeQueue = [];

const processWriteQueue = async () => {
  if (isWriting || writeQueue.length === 0) return;
  isWriting = true;
  const { file, data, resolve, reject } = writeQueue.shift();
  try {
    await fs.promises.writeFile(file, JSON.stringify(data, null, 2), 'utf8');
    resolve();
  } catch (err) {
    console.error('Error writing JSON:', err);
    reject(err);
  } finally {
    isWriting = false;
    processWriteQueue();
  }
};

const writeJson = (file, data) => {
  return new Promise((resolve, reject) => {
    writeQueue.push({ file, data, resolve, reject });
    processWriteQueue();
  });
};

const sendJson = (res, statusCode, data) => {
  res.writeHead(statusCode, {
    'Content-Type': 'application/json',
    'Access-Control-Allow-Origin': '*'
  });
  res.end(JSON.stringify(data));
};

const sendError = (res, statusCode, message) => sendJson(res, statusCode, { error: message });

// Add CORS headers helper
const setCorsHeaders = (res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, PATCH, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
};

const getBody = (req) => {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', chunk => body += chunk.toString());
    req.on('end', () => {
      try {
        resolve(body ? JSON.parse(body) : {});
      } catch (e) {
        reject(e);
      }
    });
    req.on('error', reject);
  });
};

const authenticate = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  
  if (!token) return sendError(res, 401, 'Token missing');
  
  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return sendError(res, 401, 'Token invalid/expired');
    req.userId = user.id;
    next();
  });
};

// Simple UUID generator since we're using native node
const generateUUID = () => {
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, function(c) {
    const r = Math.random() * 16 | 0, v = c == 'x' ? r : (r & 0x3 | 0x8);
    return v.toString(16);
  });
};

const server = http.createServer(async (req, res) => {
  setCorsHeaders(res);
  
  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    return res.end();
  }

  // Static file serving for Frontend
  if (req.method === 'GET' && (req.url === '/' || req.url === '/index.html' || req.url === '/index')) {
    const indexPath = path.join(__dirname, 'public', 'index.html');
    if (fs.existsSync(indexPath)) {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      return fs.createReadStream(indexPath).pipe(res);
    } else {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        return res.end('<h1>public/index.html not found.</h1>');
    }
  }

  // API Router
  const urlParts = req.url.split('?')[0].split('/').filter(Boolean);
  
  // Base path handling (api/xxx)
  if (urlParts[0] !== 'api') {
    return sendError(res, 404, 'Not found');
  }

  const route = urlParts[1];
  
  try {
    if (route === 'auth' && req.method === 'POST') {
      const isLogin = urlParts[2] === 'login';
      const isRegister = urlParts[2] === 'register';
      
      if (!isLogin && !isRegister) return sendError(res, 404, 'Not found');
      
      const body = await getBody(req);
      const { username, password } = body;
      
      if (!username || !password) return sendError(res, 400, 'Username and password required');
      
      const users = await readJson(USERS_FILE);
      
      if (isRegister) {
        if (users.find(u => u.username === username)) {
          return sendError(res, 400, 'Username already exists');
        }
        
        try {
            const passwordHash = await bcrypt.hash(password, 10);
            const newUser = { id: generateUUID(), username, passwordHash, createdAt: new Date().toISOString() };
            users.push(newUser);
            await writeJson(USERS_FILE, users);
            
            const token = jwt.sign({ id: newUser.id, username }, JWT_SECRET, { expiresIn: '24h' });
            return sendJson(res, 201, { token, user: { id: newUser.id, username } });
        } catch(err) {
            console.error("Bcrypt mapping failed", err);
            return sendError(res, 500, 'Hashing failed');
        }
      } 
      else if (isLogin) {
        const user = users.find(u => u.username === username);
        if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
          return sendError(res, 401, 'Invalid credentials');
        }
        
        const token = jwt.sign({ id: user.id, username }, JWT_SECRET, { expiresIn: '24h' });
        return sendJson(res, 200, { token, user: { id: user.id, username } });
      }
    }
    
    // Protected Routes
    if (route === 'tasks') {
      return authenticate(req, res, async () => {
        const tasks = await readJson(TASKS_FILE);
        const taskId = urlParts[2];
        const isCompleteAction = urlParts[3] === 'complete';
        
        if (req.method === 'GET') {
          const userTasks = tasks.filter(t => t.userId === req.userId);
          return sendJson(res, 200, userTasks);
        }
        
        if (req.method === 'POST') {
          const body = await getBody(req);
          const { title, description, deadline } = body;
          
          if (!title) return sendError(res, 400, 'Title is required');
          
          const newTask = {
            id: generateUUID(),
            userId: req.userId,
            title,
            description: description || '',
            status: 'todo',
            deadline: deadline || null,
            createdAt: new Date().toISOString(),
            completedAt: null
          };
          
          tasks.push(newTask);
          await writeJson(TASKS_FILE, tasks);
          return sendJson(res, 201, newTask);
        }
        
        if (!taskId) return sendError(res, 400, 'Task ID required');
        
        const taskIndex = tasks.findIndex(t => t.id === taskId && t.userId === req.userId);
        if (taskIndex === -1) return sendError(res, 404, 'Task not found');
        
        if (req.method === 'PUT') {
          const body = await getBody(req);
          const task = tasks[taskIndex];
          
          task.title = body.title !== undefined ? body.title : task.title;
          task.description = body.description !== undefined ? body.description : task.description;
          task.deadline = body.deadline !== undefined ? body.deadline : task.deadline;
          
          if (body.status && body.status !== task.status) {
            task.status = body.status;
            if (task.status === 'done' && !task.completedAt) {
              task.completedAt = new Date().toISOString();
            } else if (task.status !== 'done') {
              task.completedAt = null;
            }
          }
          
          await writeJson(TASKS_FILE, tasks);
          return sendJson(res, 200, task);
        }
        
        if (req.method === 'PATCH' && isCompleteAction) {
          const task = tasks[taskIndex];
          task.status = 'done';
          task.completedAt = new Date().toISOString();
          await writeJson(TASKS_FILE, tasks);
          return sendJson(res, 200, task);
        }
        
        if (req.method === 'DELETE') {
          tasks.splice(taskIndex, 1);
          await writeJson(TASKS_FILE, tasks);
          return sendJson(res, 200, { success: true });
        }
        
        return sendError(res, 405, 'Method not allowed');
      });
    }

    sendError(res, 404, 'Not found');
  } catch (error) {
    console.error(error);
    sendError(res, 500, 'Internal Server Error');
  }
});

server.listen(PORT, () => {
  console.log(`Kanban API & UI server running on http://localhost:${PORT}`);
});
