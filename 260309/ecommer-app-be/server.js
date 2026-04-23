const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const app = express();
const JWT_SECRET = process.env.JWT_SECRET || 'pc-world-dev-secret-change-in-production';
const SALT_ROUNDS = 10;

app.use(express.json());
app.use(cors());

mongoose
    .connect('mongodb://127.0.0.1:27017/pc_world_db')
    .then(() => console.log('✅ Đã kết nối MongoDB thành công! Database: pc_world_db'))
    .catch((err) => console.log('❌ Lỗi kết nối MongoDB:', err));

// --- Models ---
const userSchema = new mongoose.Schema(
    {
        name: { type: String, required: true },
        email: { type: String, required: true, unique: true, lowercase: true, trim: true },
        password: { type: String, required: true },
        role: { type: String, enum: ['user', 'admin'], default: 'user' }
    },
    { timestamps: true }
);

const productSchema = new mongoose.Schema(
    {
        name: { type: String, required: true, trim: true },
        price: { type: Number, required: true, min: 0 },
        image: { type: String, required: true },
        category: { type: String, required: true, trim: true },
        description: { type: String, default: '' },
        stock: { type: Number, default: 0, min: 0 }
    },
    { timestamps: true }
);

const User = mongoose.model('User', userSchema);
const Product = mongoose.model('Product', productSchema);

function signToken(user) {
    return jwt.sign(
        { userId: user._id.toString(), role: user.role, email: user.email },
        JWT_SECRET,
        { expiresIn: '7d' }
    );
}

function authMiddleware(req, res, next) {
    const header = req.headers.authorization;
    if (!header || !header.startsWith('Bearer ')) {
        return res.status(401).json({ message: 'Yêu cầu đăng nhập (thiếu token).' });
    }
    const token = header.slice(7);
    try {
        const payload = jwt.verify(token, JWT_SECRET);
        req.userId = payload.userId;
        req.userRole = payload.role;
        next();
    } catch {
        return res.status(401).json({ message: 'Token không hợp lệ hoặc đã hết hạn.' });
    }
}

function adminOnly(req, res, next) {
    if (req.userRole !== 'admin') {
        return res.status(403).json({ message: 'Chỉ quản trị viên mới được thực hiện thao tác này.' });
    }
    next();
}

// --- Seed: tài khoản admin mặc định + sản phẩm mẫu (chỉ khi DB trống) ---
const SEED_PRODUCTS = [
    {
        name: 'Ram SamSung 16GB DDR4',
        price: 1000000,
        image: 'https://picsum.photos/seed/ram1/600/400',
        category: 'RAM',
        description:
            'RAM Samsung 16GB DDR4 tốc độ cao, phù hợp gaming và làm việc văn phòng, thích hợp với các dòng laptop.',
        stock: 50
    },
    {
        name: 'Ram Corsair Vengeance LPX 16GB DDR4',
        price: 2000000,
        image: 'https://picsum.photos/seed/ram2/600/400',
        category: 'RAM',
        description: 'RAM Corsair 16GB DDR4 tốc độ cao, phù hợp với các dòng PC gaming và máy chủ cao cấp.',
        stock: 30
    },
    {
        name: 'SSD SamSung 1TB NVMe M.2',
        price: 5999000,
        image: 'https://picsum.photos/seed/ssd1/600/400',
        category: 'SSD',
        description: 'SSD 1TB NVMe siêu nhanh, đọc/ghi lên đến 4200MB/s.',
        stock: 20
    },
    {
        name: 'CPU Intel Core Ultra 5 245k',
        price: 5290000,
        image: 'https://picsum.photos/seed/cpu1/600/400',
        category: 'CPU',
        description:
            'CPU Intel Core Ultra 5 245k với hiệu năng mạnh mẽ, phù hợp cho gaming và công việc đa nhiệm.',
        stock: 15
    },
    {
        name: 'Aorus GeForce RTX 5080 XTREME 16GB',
        price: 61990000,
        image: 'https://picsum.photos/seed/vga1/600/400',
        category: 'VGA',
        description: 'Card đồ họa RTX 5080 hiệu năng cao, ray tracing và DLSS.',
        stock: 5
    }
];

async function seedIfEmpty() {
    try {
        const adminCount = await User.countDocuments({ role: 'admin' });
        if (adminCount === 0) {
            const hash = await bcrypt.hash('admin123', SALT_ROUNDS);
            await User.create({
                name: 'Quản trị viên',
                email: 'admin@pcworld.com',
                password: hash,
                role: 'admin'
            });
            console.log('📌 Đã tạo tài khoản admin: admin@pcworld.com / admin123');
        }

        const productCount = await Product.countDocuments();
        if (productCount === 0) {
            await Product.insertMany(SEED_PRODUCTS);
            console.log('📦 Đã thêm sản phẩm mẫu vào database.');
        }
    } catch (e) {
        console.error('Seed lỗi:', e.message);
    }
}

mongoose.connection.once('open', () => {
    seedIfEmpty();
});

// --- Auth ---
app.post('/api/register', async (req, res) => {
    try {
        const { name, email, password } = req.body;
        if (!name || !email || !password) {
            return res.status(400).json({ message: 'Vui lòng nhập đủ họ tên, email và mật khẩu.' });
        }
        const existing = await User.findOne({ email: email.toLowerCase() });
        if (existing) {
            return res.status(400).json({ message: 'Email này đã được sử dụng!' });
        }
        const hash = await bcrypt.hash(password, SALT_ROUNDS);
        const user = await User.create({
            name: name.trim(),
            email: email.toLowerCase().trim(),
            password: hash,
            role: 'user'
        });
        const token = signToken(user);
        res.status(201).json({
            message: 'Đăng ký thành công!',
            token,
            user: { id: user._id, name: user.name, email: user.email, role: user.role }
        });
    } catch (error) {
        console.error(error);
        res.status(500).json({ message: 'Lỗi server khi đăng ký.' });
    }
});

app.post('/api/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        if (!email || !password) {
            return res.status(400).json({ message: 'Vui lòng nhập email và mật khẩu.' });
        }
        const user = await User.findOne({ email: email.toLowerCase().trim() });
        if (!user) {
            return res.status(400).json({ message: 'Email không tồn tại trên hệ thống!' });
        }
        const ok = await bcrypt.compare(password, user.password);
        if (!ok) {
            return res.status(400).json({ message: 'Mật khẩu không chính xác!' });
        }
        const token = signToken(user);
        res.status(200).json({
            message: 'Đăng nhập thành công!',
            token,
            user: { id: user._id, name: user.name, email: user.email, role: user.role }
        });
    } catch (error) {
        console.error(error);
        res.status(500).json({ message: 'Lỗi server khi đăng nhập.' });
    }
});

app.get('/api/me', authMiddleware, async (req, res) => {
    try {
        const user = await User.findById(req.userId).select('-password');
        if (!user) {
            return res.status(404).json({ message: 'Không tìm thấy người dùng.' });
        }
        res.json({
            user: {
                id: user._id,
                name: user.name,
                email: user.email,
                role: user.role
            }
        });
    } catch (e) {
        res.status(500).json({ message: 'Lỗi server.' });
    }
});

// --- Products (public read) ---
app.get('/api/products', async (req, res) => {
    try {
        const { q, category } = req.query;
        const filter = {};
        if (q) {
            filter.name = { $regex: q, $options: 'i' };
        }
        if (category) {
            filter.category = category;
        }
        const list = await Product.find(filter).sort({ createdAt: -1 });
        res.json(list);
    } catch (e) {
        res.status(500).json({ message: 'Không tải được danh sách sản phẩm.' });
    }
});

app.get('/api/products/:id', async (req, res) => {
    try {
        const p = await Product.findById(req.params.id);
        if (!p) {
            return res.status(404).json({ message: 'Không tìm thấy sản phẩm.' });
        }
        res.json(p);
    } catch {
        res.status(400).json({ message: 'ID sản phẩm không hợp lệ.' });
    }
});

app.post('/api/products', authMiddleware, adminOnly, async (req, res) => {
    try {
        const { name, price, image, category, description, stock } = req.body;
        if (!name || price == null || !image || !category) {
            return res.status(400).json({ message: 'Thiếu tên, giá, ảnh hoặc danh mục.' });
        }
        const p = await Product.create({
            name,
            price: Number(price),
            image,
            category,
            description: description || '',
            stock: stock != null ? Number(stock) : 0
        });
        res.status(201).json(p);
    } catch (e) {
        console.error(e);
        res.status(500).json({ message: 'Không tạo được sản phẩm.' });
    }
});

app.put('/api/products/:id', authMiddleware, adminOnly, async (req, res) => {
    try {
        const { name, price, image, category, description, stock } = req.body;
        const update = {};
        if (name != null) update.name = name;
        if (price != null) update.price = Number(price);
        if (image != null) update.image = image;
        if (category != null) update.category = category;
        if (description != null) update.description = description;
        if (stock != null) update.stock = Number(stock);

        const p = await Product.findByIdAndUpdate(req.params.id, update, { new: true, runValidators: true });
        if (!p) {
            return res.status(404).json({ message: 'Không tìm thấy sản phẩm.' });
        }
        res.json(p);
    } catch {
        res.status(400).json({ message: 'Cập nhật thất bại.' });
    }
});

app.delete('/api/products/:id', authMiddleware, adminOnly, async (req, res) => {
    try {
        const p = await Product.findByIdAndDelete(req.params.id);
        if (!p) {
            return res.status(404).json({ message: 'Không tìm thấy sản phẩm.' });
        }
        res.json({ message: 'Đã xóa sản phẩm.', id: req.params.id });
    } catch {
        res.status(400).json({ message: 'Xóa thất bại.' });
    }
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
    console.log(`🚀 Server Backend đang chạy tại http://localhost:${PORT}`);
});
