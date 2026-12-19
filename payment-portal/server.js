require("dotenv").config();
const express = require("express");
const multer = require("multer");
const mongoose = require("mongoose");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_PIN = String(process.env.ADMIN_PIN || "1234").trim();
const MONGODB_URI = String(process.env.MONGODB_URI || "").trim();

app.use(express.json({ limit: "2mb" }));
app.use(express.static(path.join(__dirname, "public")));

// Stateless token so PDF links work without exposing raw PIN in URL
function getAdminToken() {
  return crypto
    .createHmac("sha256", ADMIN_PIN)
    .update("payment-portal-admin-v1")
    .digest("hex")
    .slice(0, 32);
}

function isAuthorized(req) {
  const token = req.headers["x-admin-token"] || req.query.token;
  return Boolean(token && token === getAdminToken());
}

function requireAdmin(req, res, next) {
  if (!isAuthorized(req)) {
    return res.status(401).json({ success: false, error: "Unauthorized. Please unlock with Admin PIN." });
  }
  next();
}

function formatIST() {
  return new Date().toLocaleString("en-IN", {
    timeZone: "Asia/Kolkata",
    day: "2-digit",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    hour12: true
  });
}

function sortStudents(list) {
  return list.sort((a, b) =>
    String(a.rollNo).localeCompare(String(b.rollNo), undefined, { numeric: true, sensitivity: "base" })
  );
}

// ==================== STORAGE LAYER (MongoDB + Local Fallback) ====================
const studentSchema = new mongoose.Schema({
  rollNo: { type: String, required: true, unique: true, trim: true },
  name: { type: String, required: true, trim: true },
  status: { type: String, enum: ["Pending", "Paid"], default: "Pending" },
  verified: { type: Boolean, default: false },
  submittedAt: { type: String, default: "" },
  fileName: { type: String, default: "" },
  pdfSize: { type: Number, default: 0 },
  pdfData: { type: Buffer, select: false }
});

const StudentModel = mongoose.model("Student", studentSchema);

let useMongo = false;
const LOCAL_DIR = path.join(__dirname, "local_data");
const LOCAL_DB_FILE = path.join(LOCAL_DIR, "db.json");
const LOCAL_PDF_DIR = path.join(LOCAL_DIR, "pdfs");

function ensureLocalStorage() {
  if (!fs.existsSync(LOCAL_DIR)) fs.mkdirSync(LOCAL_DIR, { recursive: true });
  if (!fs.existsSync(LOCAL_PDF_DIR)) fs.mkdirSync(LOCAL_PDF_DIR, { recursive: true });
  if (!fs.existsSync(LOCAL_DB_FILE)) {
    const seed = loadSeedStudents();
    fs.writeFileSync(LOCAL_DB_FILE, JSON.stringify(seed, null, 2));
  }
}

function loadSeedStudents() {
  const seedPath = path.join(__dirname, "students.json");
  if (!fs.existsSync(seedPath)) return [];
  try {
    const raw = JSON.parse(fs.readFileSync(seedPath, "utf8"));
    return raw
      .filter(s => s && s.name)
      .map((s, idx) => ({
        rollNo: String(s.rollNo || idx + 1).trim(),
        name: String(s.name).trim(),
        status: "Pending",
        verified: false,
        submittedAt: "",
        fileName: "",
        pdfSize: 0
      }));
  } catch {
    return [];
  }
}

function readLocalDB() {
  ensureLocalStorage();
  return JSON.parse(fs.readFileSync(LOCAL_DB_FILE, "utf8"));
}

function writeLocalDB(rows) {
  ensureLocalStorage();
  fs.writeFileSync(LOCAL_DB_FILE, JSON.stringify(rows, null, 2));
}

async function initDatabase() {
  if (MONGODB_URI) {
    await mongoose.connect(MONGODB_URI);
    useMongo = true;
    console.log("Connected to MongoDB Atlas (Persistent Storage)");
    const count = await StudentModel.countDocuments();
    if (count === 0) {
      const seed = loadSeedStudents();
      if (seed.length) await StudentModel.insertMany(seed);
      console.log("Seeded " + seed.length + " students into MongoDB.");
    }
  } else {
    ensureLocalStorage();
    console.log("WARNING: MONGODB_URI not set. Using temporary local storage.");
  }
}

// ==================== MULTER PDF UPLOAD CONFIG ====================
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 10 * 1024 * 1024 }, // 10 MB max
  fileFilter: (req, file, cb) => {
    const isPdf =
      file.mimetype === "application/pdf" ||
      file.originalname.toLowerCase().endsWith(".pdf");
    if (!isPdf) return cb(new Error("Sirf PDF file (.pdf) hi upload kar sakte hain."));
    cb(null, true);
  }
});

// ==================== PUBLIC ROUTES (STUDENT) ====================
app.get("/health", (req, res) => {
  res.json({ ok: true, storage: useMongo ? "mongodb" : "local" });
});

// Safe list for student dropdown (no PDF links leaked)
app.get("/api/students", async (req, res) => {
  try {
    let list;
    if (useMongo) {
      list = await StudentModel.find({}, "rollNo name status submittedAt").lean();
    } else {
      list = readLocalDB().map(s => ({
        rollNo: s.rollNo,
        name: s.name,
        status: s.status,
        submittedAt: s.submittedAt
      }));
    }
    res.json({ success: true, students: sortStudents(list) });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// Student PDF Upload
app.post("/api/upload", upload.single("receipt"), async (req, res) => {
  try {
    const rollNo = String(req.body.rollNo || "").trim();
    if (!rollNo) return res.status(400).json({ success: false, error: "Please apna naam select karein." });
    if (!req.file) return res.status(400).json({ success: false, error: "PDF file attach karna zaroori hai." });

    // Verify genuine PDF header (%PDF-)
    const header = req.file.buffer.subarray(0, 5).toString("utf8");
    if (header !== "%PDF-") {
      return res.status(400).json({ success: false, error: "Valid PDF file upload karein (corrupted ya fake PDF)." });
    }

    const timestamp = formatIST();

    if (useMongo) {
      const student = await StudentModel.findOne({ rollNo });
      if (!student) return res.status(404).json({ success: false, error: "Student list mein nahi mila." });

      const safeName = student.name.replace(/[^a-zA-Z0-9 _-]/g, "").replace(/\s+/g, "_");
      const safeRoll = rollNo.replace(/[^a-zA-Z0-9_-]/g, "");
      const finalFileName = safeRoll + "_" + safeName + "_Receipt.pdf";

      student.status = "Paid";
      student.verified = false;
      student.submittedAt = timestamp;
      student.fileName = finalFileName;
      student.pdfSize = req.file.size;
      student.pdfData = req.file.buffer;
      await student.save();

      return res.json({
        success: true,
        message: student.name + " ki payment PDF submit ho gayi!",
        submittedAt: timestamp
      });
    } else {
      const rows = readLocalDB();
      const idx = rows.findIndex(s => s.rollNo === rollNo);
      if (idx === -1) return res.status(404).json({ success: false, error: "Student list mein nahi mila." });

      const safeName = rows[idx].name.replace(/[^a-zA-Z0-9 _-]/g, "").replace(/\s+/g, "_");
      const safeRoll = rollNo.replace(/[^a-zA-Z0-9_-]/g, "");
      const finalFileName = safeRoll + "_" + safeName + "_Receipt.pdf";

      fs.writeFileSync(path.join(LOCAL_PDF_DIR, finalFileName), req.file.buffer);
      rows[idx].status = "Paid";
      rows[idx].verified = false;
      rows[idx].submittedAt = timestamp;
      rows[idx].fileName = finalFileName;
      rows[idx].pdfSize = req.file.size;
      writeLocalDB(rows);

      return res.json({
        success: true,
        message: rows[idx].name + " ki payment PDF submit ho gayi!",
        submittedAt: timestamp
      });
    }
  } catch (err) {
    res.status(500).json({ success: false, error: err.message || "Upload failed." });
  }
});

// ==================== ADMIN ROUTES (MA'AM) ====================
app.post("/api/admin/login", (req, res) => {
  const pin = String((req.body && req.body.pin) || "").trim();
  if (pin !== ADMIN_PIN) {
    return res.status(401).json({ success: false, error: "Galat PIN! Dobara try karein." });
  }
  res.json({ success: true, token: getAdminToken() });
});

app.get("/api/admin/students", requireAdmin, async (req, res) => {
  try {
    let list;
    if (useMongo) {
      list = await StudentModel.find({}, "rollNo name status verified submittedAt fileName pdfSize").lean();
    } else {
      list = readLocalDB();
    }
    res.json({
      success: true,
      storage: useMongo ? "mongodb" : "local",
      students: sortStudents(list)
    });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// View or Download Student PDF
app.get("/api/receipt/:rollNo", requireAdmin, async (req, res) => {
  try {
    const rollNo = String(req.params.rollNo).trim();
    const isDownload = req.query.download === "1";

    let pdfBuffer = null;
    let fileName = "Receipt.pdf";

    if (useMongo) {
      const student = await StudentModel.findOne({ rollNo }).select("+pdfData");
      if (!student || !student.pdfData) {
        return res.status(404).send("Receipt PDF not found for this student.");
      }
      pdfBuffer = student.pdfData;
      fileName = student.fileName || "Receipt.pdf";
    } else {
      const rows = readLocalDB();
      const student = rows.find(s => s.rollNo === rollNo);
      if (!student || !student.fileName) {
        return res.status(404).send("Receipt PDF not found for this student.");
      }
      const filePath = path.join(LOCAL_PDF_DIR, student.fileName);
      if (!fs.existsSync(filePath)) return res.status(404).send("PDF file missing on disk.");
      pdfBuffer = fs.readFileSync(filePath);
      fileName = student.fileName;
    }

    res.setHeader("Content-Type", "application/pdf");
    res.setHeader(
      "Content-Disposition",
      (isDownload ? "attachment" : "inline") + '; filename="' + fileName + '"'
    );
    res.send(pdfBuffer);
  } catch (err) {
    res.status(500).send("Error loading PDF: " + err.message);
  }
});

// Cross-Verify Toggle
app.patch("/api/admin/verify/:rollNo", requireAdmin, async (req, res) => {
  try {
    const rollNo = String(req.params.rollNo).trim();
    const verified = Boolean(req.body && req.body.verified);

    if (useMongo) {
      const updated = await StudentModel.findOneAndUpdate(
        { rollNo },
        { verified },
        { new: true }
      );
      if (!updated) return res.status(404).json({ success: false, error: "Student not found." });
      return res.json({ success: true, verified: updated.verified });
    } else {
      const rows = readLocalDB();
      const idx = rows.findIndex(s => s.rollNo === rollNo);
      if (idx === -1) return res.status(404).json({ success: false, error: "Student not found." });
      rows[idx].verified = verified;
      writeLocalDB(rows);
      return res.json({ success: true, verified });
    }
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// Bulk Import 69 Students (Copy-paste directly from Excel)
app.post("/api/admin/import", requireAdmin, async (req, res) => {
  try {
    const rawText = String((req.body && req.body.rawText) || "").trim();
    const replaceAll = Boolean(req.body && req.body.replaceAll);
    if (!rawText) return res.status(400).json({ success: false, error: "Names list khali hai." });

    const lines = rawText.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
    const parsed = [];
    const seenRolls = new Set();

    lines.forEach((line, index) => {
      let rollNo, name;
      if (line.includes("\t")) {
        const parts = line.split("\t").map(p => p.trim()).filter(Boolean);
        rollNo = parts.length >= 2 ? parts[0] : String(index + 1);
        name = parts.length >= 2 ? parts.slice(1).join(" ") : parts[0];
      } else if (line.includes(",")) {
        const parts = line.split(",").map(p => p.trim()).filter(Boolean);
        rollNo = parts.length >= 2 ? parts[0] : String(index + 1);
        name = parts.length >= 2 ? parts.slice(1).join(" ") : parts[0];
      } else {
        rollNo = String(index + 1);
        name = line;
      }

      // Skip common header row if pasted from Excel
      if (index === 0 && /^(s\.?\s*no|roll|sr\.?\s*no|name|student\s*name)$/i.test(name)) return;
      if (!name || seenRolls.has(rollNo)) return;
      seenRolls.add(rollNo);
      parsed.push({ rollNo, name });
    });

    if (!parsed.length) {
      return res.status(400).json({ success: false, error: "Koi valid student name parse nahi hua." });
    }

    if (useMongo) {
      if (replaceAll) {
        await StudentModel.deleteMany({});
        await StudentModel.insertMany(parsed);
      } else {
        for (const item of parsed) {
          await StudentModel.updateOne(
            { rollNo: item.rollNo },
            { $set: { name: item.name }, $setOnInsert: { status: "Pending", verified: false } },
            { upsert: true }
          );
        }
      }
    } else {
      let rows = replaceAll ? [] : readLocalDB();
      const map = new Map(rows.map(r => [r.rollNo, r]));
      parsed.forEach(item => {
        if (map.has(item.rollNo)) {
          map.get(item.rollNo).name = item.name;
        } else {
          map.set(item.rollNo, {
            rollNo: item.rollNo,
            name: item.name,
            status: "Pending",
            verified: false,
            submittedAt: "",
            fileName: "",
            pdfSize: 0
          });
        }
      });
      writeLocalDB(Array.from(map.values()));
    }

    res.json({ success: true, count: parsed.length, message: parsed.length + " students successfully imported!" });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// Multer & global error handler
app.use((err, req, res, next) => {
  if (err && err.code === "LIMIT_FILE_SIZE") {
    return res.status(400).json({ success: false, error: "PDF size 10 MB se zyada nahi honi chahiye." });
  }
  if (err) {
    return res.status(400).json({ success: false, error: err.message || "Request error." });
  }
  next();
});

initDatabase()
  .then(() => {
    app.listen(PORT, () => console.log("Server running on port " + PORT));
  })
  .catch(err => {
    console.error("Failed to start server:", err);
    process.exit(1);
  });
