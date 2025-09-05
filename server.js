const express = require('express');
const bodyParser = require('body-parser');
const sql = require('mssql');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');

const app = express();
app.use(bodyParser.json());

const PORT = 3000;
const JWT_SECRET = '6115c4c9-3c32-4504-be2f-37b64879298a 4146e36a-4479-4807-bdf9-284d9f45c893 98775b7f-45cf-48fa-92f9-4d2782e0eea0'; // JWT 密钥，自定义

// MSSQL 配置
const dbConfig = {
    user: 'sa', // 或你创建的 node_user
    password: 'hsonline',
    server: 'localhost', // 或 localhost\\SQLEXPRESS
    database: 'MyAppDB_JWT',
    options: {
        encrypt: false,
        trustServerCertificate: true
    }
};

// JWT 中间件
function authenticateToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (!token) return res.status(401).json({ message: 'Token missing' });

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) return res.status(403).json({ message: 'Invalid token' });
        req.user = user;
        next();
    });
}

// 登录 API
app.post('/login', async (req, res) => {
    const { username, password } = req.body;

    try {
        const pool = await sql.connect(dbConfig);
        const result = await pool.request()
            .input('Username', sql.NVarChar, username)
            .query('SELECT * FROM dbo.Users WHERE Username = @Username');

        const user = result.recordset[0];
        if (!user) return res.status(401).json({ message: 'User not found' });

        // 验证密码
        // 这里示例直接明文对比，生产请使用 bcrypt.hash / compare
        const validPassword = password === user.PasswordHash; 
        if (!validPassword) return res.status(401).json({ message: 'Incorrect password' });

        // 生成 JWT
        const token = jwt.sign({ userId: user.UserID, username: user.Username }, JWT_SECRET, { expiresIn: '1h' });
        res.json({ message: 'success', token });

    } catch (err) {
        console.error(err);
        res.status(500).json({ message: 'Server error' });
    }
});

// 获取所有用户
app.get('/users', authenticateToken, async (req, res) => {
    try {
        const pool = await sql.connect(dbConfig);
        const result = await pool.request().query('SELECT UserID, Username, FullName, Email, CreatedAt FROM dbo.Users');
        res.json(result.recordset);
    } catch (err) {
        console.error(err);
        res.status(500).json({ message: 'Server error' });
    }
});

// 创建新用户
app.post('/users', authenticateToken, async (req, res) => {
    const { username, password, fullName, email } = req.body;
    try {
        const pool = await sql.connect(dbConfig);
        await pool.request()
            .input('Username', sql.NVarChar, username)
            .input('PasswordHash', sql.NVarChar, password) // 生产请用 bcrypt.hash
            .input('FullName', sql.NVarChar, fullName)
            .input('Email', sql.NVarChar, email)
            .query('INSERT INTO dbo.Users (Username, PasswordHash, FullName, Email) VALUES (@Username, @PasswordHash, @FullName, @Email)');
        res.json({ message: 'User created' });
    } catch (err) {
        console.error(err);
        res.status(500).json({ message: 'Server error' });
    }
});

// 更新用户
app.put('/users/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;
    const { fullName, email } = req.body;
    try {
        const pool = await sql.connect(dbConfig);
        await pool.request()
            .input('UserID', sql.Int, id)
            .input('FullName', sql.NVarChar, fullName)
            .input('Email', sql.NVarChar, email)
            .query('UPDATE dbo.Users SET FullName=@FullName, Email=@Email WHERE UserID=@UserID');
        res.json({ message: 'User updated' });
    } catch (err) {
        console.error(err);
        res.status(500).json({ message: 'Server error' });
    }
});

// 删除用户
app.delete('/users/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;
    try {
        const pool = await sql.connect(dbConfig);
        await pool.request()
            .input('UserID', sql.Int, id)
            .query('DELETE FROM dbo.Users WHERE UserID=@UserID');
        res.json({ message: 'User deleted' });
    } catch (err) {
        console.error(err);
        res.status(500).json({ message: 'Server error' });
    }
});

// 启动服务器
app.listen(PORT, () => {
    console.log(`Server running at http://localhost:${PORT}`);
});