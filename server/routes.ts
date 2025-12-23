import type { Express, Request, Response, NextFunction } from "express";
import { createServer, type Server } from "http";
import { storage } from "./storage";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import crypto from "crypto";
import rateLimit from "express-rate-limit";
import { loginSchema, validateKeySchema, generateKeysSchema } from "@shared/schema";
import { z } from "zod";

const JWT_SECRET = process.env.SESSION_SECRET || "kingvypers-secret-key";
const DEFAULT_ADMIN_USERNAME = "admin";
const DEFAULT_ADMIN_PASSWORD = "admin123";

interface AuthRequest extends Request {
  adminId?: number;
}

function generateKeyCode(): string {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const segments: string[] = [];
  for (let i = 0; i < 4; i++) {
    let segment = "";
    for (let j = 0; j < 4; j++) {
      segment += chars[crypto.randomInt(chars.length)];
    }
    segments.push(segment);
  }
  return segments.join("-");
}

const authMiddleware = async (req: AuthRequest, res: Response, next: NextFunction) => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return res.status(401).json({ message: "Unauthorized" });
  }

  const token = authHeader.substring(7);
  try {
    const decoded = jwt.verify(token, JWT_SECRET) as { adminId: number };
    req.adminId = decoded.adminId;
    next();
  } catch {
    return res.status(401).json({ message: "Invalid token" });
  }
};

const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  message: { message: "Too many requests, please try again later" },
});

const keyValidationLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 30,
  message: { message: "Too many validation attempts, please wait" },
});

export async function registerRoutes(
  httpServer: Server,
  app: Express
): Promise<Server> {
  app.use("/api", apiLimiter);

  await ensureDefaultAdmin();

  app.post("/api/auth/login", async (req, res) => {
    try {
      const data = loginSchema.parse(req.body);
      const admin = await storage.getAdminByUsername(data.username);
      
      if (!admin) {
        return res.status(401).json({ message: "Invalid credentials" });
      }

      const validPassword = await bcrypt.compare(data.password, admin.passwordHash);
      if (!validPassword) {
        return res.status(401).json({ message: "Invalid credentials" });
      }

      const token = jwt.sign({ adminId: admin.id }, JWT_SECRET, { expiresIn: "7d" });
      res.json({ token, username: admin.username });
    } catch (error) {
      if (error instanceof z.ZodError) {
        return res.status(400).json({ message: error.errors[0].message });
      }
      console.error("Login error:", error);
      res.status(500).json({ message: "Internal server error" });
    }
  });

  app.post("/api/auth/change-password", authMiddleware, async (req: AuthRequest, res) => {
    try {
      const { currentPassword, newPassword } = req.body;
      
      if (!currentPassword || !newPassword) {
        return res.status(400).json({ message: "Current and new password required" });
      }

      const admin = await storage.getAdmin(req.adminId!);
      if (!admin) {
        return res.status(404).json({ message: "Admin not found" });
      }

      const validPassword = await bcrypt.compare(currentPassword, admin.passwordHash);
      if (!validPassword) {
        return res.status(401).json({ message: "Current password is incorrect" });
      }

      const newHash = await bcrypt.hash(newPassword, 10);
      await storage.updateAdminPassword(admin.id, newHash);

      res.json({ message: "Password changed successfully" });
    } catch (error) {
      console.error("Change password error:", error);
      res.status(500).json({ message: "Internal server error" });
    }
  });

  app.get("/api/keys", authMiddleware, async (req, res) => {
    try {
      const keys = await storage.getAllKeys();
      res.json(keys);
    } catch (error) {
      console.error("Get keys error:", error);
      res.status(500).json({ message: "Internal server error" });
    }
  });

  app.post("/api/keys/generate", authMiddleware, async (req, res) => {
    try {
      const data = generateKeysSchema.parse(req.body);
      const generatedKeys = [];

      for (let i = 0; i < data.quantity; i++) {
        let keyCode: string;
        let exists = true;
        
        while (exists) {
          keyCode = generateKeyCode();
          const existing = await storage.getKeyByCode(keyCode);
          exists = !!existing;
        }

        const key = await storage.createKey({
          keyCode: keyCode!,
          durationMonths: data.durationMonths,
          price: data.price,
          notes: data.notes || null,
        });
        
        generatedKeys.push(key);

        await storage.createLog({
          action: "created",
          keyId: key.id,
          details: `Key generated with ${data.durationMonths} month duration`,
        });
      }

      res.json({ keys: generatedKeys });
    } catch (error) {
      if (error instanceof z.ZodError) {
        return res.status(400).json({ message: error.errors[0].message });
      }
      console.error("Generate keys error:", error);
      res.status(500).json({ message: "Internal server error" });
    }
  });

  app.delete("/api/keys/:id", authMiddleware, async (req, res) => {
    try {
      const id = parseInt(req.params.id);
      if (isNaN(id)) {
        return res.status(400).json({ message: "Invalid key ID" });
      }

      const key = await storage.getKey(id);
      if (!key) {
        return res.status(404).json({ message: "Key not found" });
      }

      await storage.deleteKey(id);
      await storage.createLog({
        action: "deleted",
        keyId: null,
        details: `Key ${key.keyCode} deleted`,
      });

      res.json({ message: "Key deleted successfully" });
    } catch (error) {
      console.error("Delete key error:", error);
      res.status(500).json({ message: "Internal server error" });
    }
  });

  app.patch("/api/keys/:id/blacklist", authMiddleware, async (req, res) => {
    try {
      const id = parseInt(req.params.id);
      if (isNaN(id)) {
        return res.status(400).json({ message: "Invalid key ID" });
      }

      const key = await storage.getKey(id);
      if (!key) {
        return res.status(404).json({ message: "Key not found" });
      }

      const updated = await storage.updateKey(id, { status: "blacklisted" });
      await storage.createLog({
        action: "blacklisted",
        keyId: id,
        details: `Key ${key.keyCode} blacklisted`,
      });

      res.json(updated);
    } catch (error) {
      console.error("Blacklist key error:", error);
      res.status(500).json({ message: "Internal server error" });
    }
  });

  app.patch("/api/keys/:id/reset", authMiddleware, async (req, res) => {
    try {
      const id = parseInt(req.params.id);
      if (isNaN(id)) {
        return res.status(400).json({ message: "Invalid key ID" });
      }

      const key = await storage.getKey(id);
      if (!key) {
        return res.status(404).json({ message: "Key not found" });
      }

      const updated = await storage.updateKey(id, {
        hwid: null,
      });
      
      await storage.createLog({
        action: "reset",
        keyId: id,
        details: `Key ${key.keyCode} HWID reset`,
      });

      res.json(updated);
    } catch (error) {
      console.error("Reset key error:", error);
      res.status(500).json({ message: "Internal server error" });
    }
  });

  app.post("/api/validate-key", keyValidationLimiter, async (req, res) => {
    try {
      const data = validateKeySchema.parse(req.body);
      const key = await storage.getKeyByCode(data.key);

      if (!key) {
        return res.status(404).json({
          success: false,
          message: "Key not found",
        });
      }

      if (key.status === "blacklisted") {
        return res.status(403).json({
          success: false,
          message: "This key has been blacklisted",
        });
      }

      if (key.status === "expired") {
        return res.status(403).json({
          success: false,
          message: "This key has expired",
        });
      }

      if (key.status === "active") {
        if (key.hwid && key.hwid !== data.hwid) {

          return res.status(403).json({
            success: false,
            message: "This key is already bound to another device",
          });
        }

        if (key.expiresAt && new Date(key.expiresAt) < new Date()) {
          await storage.updateKey(key.id, { status: "expired" });
          return res.status(403).json({
            success: false,
            message: "This key has expired",
          });
        }

        return res.json({
          success: true,
          message: "Key validated successfully",
          expiresAt: key.expiresAt,
        });
      }

      if (key.status === "unused") {
        const activatedAt = new Date();
        const expiresAt = new Date(activatedAt);
        expiresAt.setMonth(expiresAt.getMonth() + key.durationMonths);

        await storage.updateKey(key.id, {
          status: "active",
          hwid: data.hwid,
          activatedAt,
          expiresAt,
        });

        await storage.createLog({
          action: "activated",
          keyId: key.id,
          details: `Key activated with HWID: ${data.hwid.slice(0, 12)}...`,
        });

        return res.json({
          success: true,
          message: "Key activated successfully",
          expiresAt,
        });
      }

      res.status(400).json({
        success: false,
        message: "Unknown key status",
      });
    } catch (error) {
      if (error instanceof z.ZodError) {
        return res.status(400).json({
          success: false,
          message: error.errors[0].message,
        });
      }
      console.error("Validate key error:", error);
      res.status(500).json({
        success: false,
        message: "Internal server error",
      });
    }
  });

  app.get("/api/check-key/:key", keyValidationLimiter, async (req, res) => {
    try {
      const keyCode = req.params.key;
      const key = await storage.getKeyByCode(keyCode);

      if (!key) {
        return res.status(404).json({
          success: false,
          message: "Key not found",
        });
      }

      if (key.status === "active" && key.expiresAt && new Date(key.expiresAt) < new Date()) {
        await storage.updateKey(key.id, { status: "expired" });
        return res.json({
          success: true,
          status: "expired",
          message: "This key has expired",
        });
      }

      res.json({
        success: true,
        status: key.status,
        expiresAt: key.expiresAt,
        message: `Key status: ${key.status}`,
      });
    } catch (error) {
      console.error("Check key error:", error);
      res.status(500).json({
        success: false,
        message: "Internal server error",
      });
    }
  });

  app.get("/api/dashboard/stats", authMiddleware, async (req, res) => {
    try {
      const stats = await storage.getDashboardStats();
      res.json(stats);
    } catch (error) {
      console.error("Dashboard stats error:", error);
      res.status(500).json({ message: "Internal server error" });
    }
  });

  app.get("/api/revenue/stats", authMiddleware, async (req, res) => {
    try {
      const stats = await storage.getRevenueStats();
      res.json(stats);
    } catch (error) {
      console.error("Revenue stats error:", error);
      res.status(500).json({ message: "Internal server error" });
    }
  });

  app.get("/api/health", (req, res) => {
    res.json({ status: "ok", timestamp: new Date().toISOString() });
  });

  return httpServer;
}

async function ensureDefaultAdmin() {
  const existingAdmin = await storage.getAdminByUsername(DEFAULT_ADMIN_USERNAME);
  if (!existingAdmin) {
    const passwordHash = await bcrypt.hash(DEFAULT_ADMIN_PASSWORD, 10);
    await storage.createAdmin({
      username: DEFAULT_ADMIN_USERNAME,
      passwordHash,
    });
    console.log(`Default admin created: ${DEFAULT_ADMIN_USERNAME}`);
  }
}
