const express = require("express");
const mongoose = require("mongoose");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");
const cors = require("cors");
const bodyParser = require("body-parser");

const app = express();
app.use(express.json());
app.use(bodyParser.urlencoded({ extended: true }));
app.use(cors());

const jwt_secret = process.env.JWT_SECRET || "your_secret_key";
const port = process.env.PORT || 5000;
const mongouri = "mongodb://localhost:27017/dabs";

mongoose.connect(mongouri).then(() => {
  console.log('MongoDB Connected Successfully!');
}).catch((err) => {
  console.log("MongoDB Connection Error : ", err);
})

const userSchema = new mongoose.Schema({
  name: String,
  email: { type: String, unique: true },
  password: String,
  role: { type: String, enum: ["patient", "doctor", "admin"], default: "patient" },
});

const doctorSchema = new mongoose.Schema({
  name: String,
  email: String,
  password: String,
  role: { type: String, default: "doctor" },
  specialization: String,
  experience: Number,
  fees: Number,
});

const appointmentSchema = new mongoose.Schema({
  patientId: { type: mongoose.Schema.Types.ObjectId, ref: "User" },
  doctorId: { type: mongoose.Schema.Types.ObjectId, ref: "Doctor" },
  date: String,
  time: String,
  status: { type: String, enum: ["pending", "approved", "cancelled"], default: "pending" }
});

const User = mongoose.model("User", userSchema);
const Doctor = mongoose.model("Doctor", doctorSchema);
const Appointment = mongoose.model("Appointment", appointmentSchema);

const authMiddleware = (req, res, next) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ message: "Unauthorized" });
  try {
    const decoded = jwt.verify(token, jwt_secret);
    req.user = decoded;
    next();
  } catch {
    res.status(401).json({ message: "Invalid Token" });
  }
};

app.post("/api/register", async (req, res) => {
  const { name, email, password } = req.body;
  const existingUser = await User.findOne({ email });
  if (existingUser) {
    return res.status(400).json({ message: "User already exists! Please try a different email." });
  }
  try {
    const hashedPassword = await bcrypt.hash(password, 10);
    await User.create({ name, email, password: hashedPassword });
    res.json({ message: "User registered successfully", redirect: "/login" });
  } catch (error) {
    console.error("Registration failed:", error);
    res.status(500).json({ message: "Registration failed due to server error." });
  }
});

app.post("/api/login", async (req, res) => {
  const { email, password } = req.body;
  const user = await User.findOne({ email });
  if (!user) return res.status(400).json({ message: "Invalid Credentials" });
  const isMatch = await bcrypt.compare(password, user.password);
  if (!isMatch) return res.status(400).json({ message: "Invalid Credentials" });
  const token = jwt.sign({ id: user._id, role: user.role }, jwt_secret);
  res.json({ token, user });
});

app.get("/api/doctor/appointments", authMiddleware, async (req, res) => {
  try {
    if (req.user.role !== "doctor") {
      return res.status(403).json({ message: "Access denied" });
    }
    const appointments = await Appointment.find({ doctorId: req.user.id }).populate("patientId", "-password -role");

    res.json(appointments);
  } catch (err) {
    console.error("Error fetching doctor appointments", err);
    res.status(500).json({ message: "Server error" });
  }
});

app.post("/api/doctor/login", async (req, res) => {
  const { email, password } = req.body;
  try {
    const doctor = await Doctor.findOne({ email });
    if (!doctor) {
      return res.status(400).json({ message: "Invalid Credentials" });
    }
    const isMatch = bcrypt.compare(password, doctor.password);
    if (!isMatch) {
      return res.status(400).json({ message: "Invalid Credentials" });
    }
    const token = jwt.sign({ id: doctor._id, role: "doctor" }, jwt_secret, { expiresIn: "12h" });
    res.json({ token, doctor });
  } catch (error) {
    console.error("Doctor login error:", error);
    res.status(500).json({ message: "Server error during doctor login" });
  }
});



app.put("/api/user/profile", authMiddleware, async (req, res) => {
  try {
    const { name, email } = req.body;
    const user = await User.findByIdAndUpdate(
      req.user.id,
      { name, email },
      { new: true, runValidators: true }
    ).select("-password");
    res.json(user);
  } catch (err) {
    res.status(500).json({ message: "Failed to update profile" });
  }
});


app.get("/api/our-doctors", async (req, res) => {
  const doctors = await Doctor.find();
  res.json(doctors);
});

app.get("/api/user/profile", authMiddleware, async (req, res) => {
  try {
    const user = await User.findById(req.user.id).select("-password"); // exclude password
    if (!user) {
      return res.status(404).json({ message: "User not found" });
    }
    res.json(user);
  } catch (err) {
    res.status(500).json({ message: "Server error" });
  }
});

app.get("/api/book-doctor/:doctorId", async (req, res) => {
  const { doctorId } = req.params;
  try {
    const doctor = await Doctor.findById(doctorId);
    if (!doctor) return res.status(404).json({ message: "Doctor not found" });
    res.json(doctor);
  } catch (error) {
    console.error("Error fetching doctor by ID:", error);
    res.status(500).json({ message: "Server error" });
  }
});

app.delete("/api/appointments/:appointmentId", authMiddleware, async (req, res) => {
  try {
    const { appointmentId } = req.params;
    const deleted = await Appointment.findByIdAndDelete(appointmentId);

    if (!deleted) {
      return res.status(404).json({ message: "Appointment not found" });
    }
    res.json({ message: "Appointment removed successfully" });
  } catch (error) {
    res.status(500).json({ message: "Server error removing appointment" });
  }
});

app.put("/api/appointments/:appointmentId", authMiddleware, async (req, res) => {
  try {
    const { appointmentId } = req.params;
    const { date, time } = req.body;

    const updated = await Appointment.findOneAndUpdate(
      { _id: appointmentId, patientId: req.user.id },
      { date, time },
      { new: true }
    );

    if (!updated) {
      return res.status(404).json({ message: "Appointment not found or unauthorized" });
    }

    res.json({ message: "Appointment updated successfully", appointment: updated });
  } catch (error) {
    console.error("Error updating appointment:", error);
    res.status(500).json({ message: "Server error updating appointment" });
  }
});



app.post("/api/appointments", authMiddleware, async (req, res) => {
  const { doctorId, date, time } = req.body;
  const conflict = await Appointment.findOne({ doctorId, date, time, status: { $ne: "cancelled" } });
  if (conflict) return res.status(401).json({ message: "Slot already booked" });

  const appointment = await Appointment.create({
    patientId: req.user.id,
    doctorId,
    date,
    time,
  });
  res.json(appointment);
});


app.get("/api/appointments", authMiddleware, async (req, res) => {
  const appointments = await Appointment.find({ patientId: req.user.id }).populate("doctorId");
  res.json(appointments);
});

app.put("/api/doctor/appointments/:id/status", authMiddleware, async (req, res) => {
  try {
    const { status } = req.body;
    const appointment = await Appointment.findByIdAndUpdate(
      req.params.id,
      { status },
      { new: true }
    ).populate("patientId doctorId");

    res.json(appointment);
  } catch (error) {
    res.status(500).json({ message: "Failed to update status" });
  }
});


app.post("/api/admin/login", async (req, res) => {
  const { email, password } = req.body; //admin123 - pass
  try {
    const admin = await User.findOne({ email, role: "admin" });
    if (!admin || !(await bcrypt.compare(password, admin.password))) {
      return res.status(400).json({ message: "Invalid admin credentials" });
    }
    const token = jwt.sign({ id: admin._id, role: "admin" }, jwt_secret, { expiresIn: "24h" });
    res.json({ token, admin: { id: admin._id, name: admin.name, email: admin.email } });
  } catch (error) {
    res.status(500).json({ message: "Server error" });
  }
});


app.get("/api/admin/users", authMiddleware, async (req, res) => {
  if (req.user.role !== "admin") return res.status(403).json({ message: "Admin access required" });
  const users = await User.find({ role: { $ne: "admin" } }).select("-password");
  res.json(users);
});


app.get("/api/admin/doctors", authMiddleware, async (req, res) => {
  if (req.user.role !== "admin") return res.status(403).json({ message: "Admin access required" });
  const doctors = await Doctor.find().select("-password");
  res.json(doctors);
});


app.post("/api/admin/doctors", authMiddleware, async (req, res) => {
  if (req.user.role !== "admin") return res.status(403).json({ message: "Admin access required" });
  try {
    const hashedPassword = await bcrypt.hash(req.body.password, 10);
    const doctor = new Doctor({
      ...req.body,
      password: hashedPassword,
      role: "doctor"
    });
    await doctor.save();
    res.json(doctor);
  } catch (error) {
    res.status(400).json({ message: error.message });
  }
});


app.delete("/api/admin/doctors/:id", authMiddleware, async (req, res) => {
  if (req.user.role !== "admin") return res.status(403).json({ message: "Admin access required" });
  try {
    await Doctor.findByIdAndDelete(req.params.id);
    res.json({ message: "Doctor removed" });
  } catch (error) {
    res.status(500).json({ message: "Failed to remove doctor" });
  }
});

app.listen(port, () => {
  console.log(`Server running on ${port}`);
});