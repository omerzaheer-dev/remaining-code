import crypto, { createHash } from "crypto";
import jwt from "jsonwebtoken";
import type { Secret, SignOptions } from "jsonwebtoken";

declare const process: { env: Record<string, string | undefined> };

export interface TokenPair {
  tokenId: string;
  tokenString: string;
  combined: string;
}
export function generateTokenPair(): TokenPair {
  const tokenId = crypto.randomUUID();
  const tokenString = crypto.randomBytes(64).toString("hex");
  const combined = `${tokenId}.${tokenString}`;
  return { tokenId, tokenString, combined };
}
export function hashToken(tokenString: string): string {
  return createHash("sha256").update(tokenString).digest("hex");
}

export function safeCompareHash(left: string, right: string): boolean {
  if (left.length !== right.length) return false;
  let diff = 0;
  for (let i = 0; i < left.length; i += 1) {
    diff |= left.charCodeAt(i) ^ right.charCodeAt(i);
  }
  return diff === 0;
}

export function sha256(x: string): string {
  return crypto.createHash("sha256").update(x).digest("hex");
}

export interface OtpResult {
  otp: string;
  otpHash: string;
  otpExpiry: Date;
}

export function generateFourDigitOtp(expiryMinutes = 10): OtpResult {
  const otp = crypto.randomInt(1000, 10000).toString();
  const otpHash = hashToken(otp);
  const otpExpiry = new Date(Date.now() + expiryMinutes * 60 * 1000);
  return { otp, otpHash, otpExpiry };
}

export interface RefreshToken {
  tokenId: string;
  combined: string;
  tokenHash: string;
}

export function generateRefreshToken(): RefreshToken {
  const { tokenId, tokenString, combined } = generateTokenPair();
  const tokenHash = hashToken(tokenString);
  return { tokenId, combined, tokenHash };
}

interface UserLike {
  _id: string | number | { toString: () => string };
  email?: string;
  phone?: string;
}

export const generateAccessToken = (user: UserLike): string => {
  const secret = process.env.JWT_ACCESS_SECRET;
  if (!secret) {
    throw new Error("JWT_ACCESS_SECRET is not defined in environment variables");
  }
  const expiresInEnv = process.env.ACCESS_TOKEN_EXPIRY ?? "15m";
  const expiresIn: SignOptions["expiresIn"] = /^\d+$/.test(expiresInEnv)
    ? Number(expiresInEnv)
    : (expiresInEnv as `${number}${"s" | "m" | "h" | "d"}`);
  const payload = {
    _id: user._id?.toString?.() ?? user._id,
    email: user.email,
    phone: user.phone,
  };

  return jwt.sign(payload, secret as Secret, { expiresIn });
};