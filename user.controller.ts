import crypto from "crypto";
import type { Request, RequestHandler, Response } from "express";
import { RefreshToken, User } from "./models.ts";
import type {
  LoginInput,
  RegisterInput,
  ResendOtpInput,
  RequestResetOtpInput,
  ResetPasswordInput,
  VerifyOtpInput,
} from "./user.schema.ts";
import { ApiError } from "../../utils/ApiError.ts";
import { ApiResponse } from "../../utils/ApiResponse.ts";
import { asyncHandler } from "../../utils/asyncHandler.ts";
import { refreshTokenOptions } from "../../utils/cookies.ts";
import {
  generateAccessToken,
  generateFourDigitOtp,
  generateRefreshToken,
  hashToken,
  safeCompareHash,
} from "./tokens.ts";
import { sendOtpEmail } from "./email.ts";
import { sendOtpSms } from "./sms.ts";

declare const process: { env: Record<string, string | undefined> };

type OtpChannel = "email" | "phone";
type OtpPurpose = "verification" | "reset-password";

interface OtpDestination {
  channel: OtpChannel;
  value: string;
}

const REFRESH_TOKEN_TTL_MS = 3 * 24 * 60 * 60 * 1000;
const OTP_RESEND_COOLDOWN_MS = 60 * 1000;
const PUBLIC_USER_SELECT =
  "_id firstName lastName email phone isVerified createdAt updatedAt";
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const PHONE_REGEX = /^\+?[0-9]{8,15}$/;
const MAX_OTP_ATTEMPTS = 5;
function normalizeEmail(email?: string): string | undefined {
  if (!email) return undefined;
  const normalized = String(email).trim().toLowerCase();
  if (!normalized || !EMAIL_REGEX.test(normalized)) return undefined;
  return normalized;
}
function normalizePhone(phone?: string): string | undefined {
  if (!phone) return undefined;
  const normalized = String(phone).trim();
  if (!normalized || !PHONE_REGEX.test(normalized)) return undefined;
  return normalized;
}
function buildIdentifierQuery(identifier: string): { email?: string; phone?: string } {
  const value = String(identifier).trim();
  if (!value) return {};
  const maybeEmail = normalizeEmail(value);
  if (maybeEmail) {
    return { email: maybeEmail };
  }
  const maybePhone = normalizePhone(value);
  if (maybePhone) {
    return { phone: maybePhone };
  }
  return {};
}
function isProduction(): boolean {
  return (process.env.NODE_ENV || "").toLowerCase() === "production";
}

function resolveRegisterOtpDestination(email?: string, phone?: string): OtpDestination {
  if (email && phone) {
    throw new ApiError(400, "Provide either email or phone, not both");
  }
  if (email) {
    return { channel: "email", value: email };
  }
  if (phone) {
    return { channel: "phone", value: phone };
  }
  throw new ApiError(400, "Either email or phone is required");
}

function resolveOtpDestinationFromQuery(
  query: { email?: string; phone?: string },
  user: { email?: string; phone?: string }
): OtpDestination {
  if (query.email) {
    if (!user.email) {
      throw new ApiError(400, "Email not available for this account");
    }
    return { channel: "email", value: user.email };
  }

  if (query.phone) {
    if (!user.phone) {
      throw new ApiError(400, "Phone not available for this account");
    }
    return { channel: "phone", value: user.phone };
  }

  throw new ApiError(400, "Invalid identifier");
}

function maskOtpDestination(destination: OtpDestination): string {
  if (destination.channel === "email") {
    const [local, domain] = destination.value.split("@");
    if (!local || !domain) return destination.value;
    const safeLocal = local.length <= 2 ? `${local[0] || ""}*` : `${local.slice(0, 2)}***`;
    return `${safeLocal}@${domain}`;
  }

  const digits = destination.value.replace(/\D/g, "");
  if (digits.length <= 4) return "****";
  return `******${digits.slice(-4)}`;
}

async function dispatchOtp(destination: OtpDestination, otp: string, purpose: OtpPurpose): Promise<void> {
  try {
    if (destination.channel === "email") {
      await sendOtpEmail(destination.value, otp, purpose);
      return;
    }

    await sendOtpSms(destination.value, otp, purpose);
  } catch (error: any) {
    const message = String(error?.message || "OTP delivery failed");
    const looksLikeConfigError = /not configured/i.test(message);

    if (!isProduction() && looksLikeConfigError) {
      return;
    }

    throw new ApiError(502, message);
  }
}

function ensureResendCooldown(lastSentAt?: Date | null): void {
  if (!lastSentAt) return;
  const elapsedMs = Date.now() - new Date(lastSentAt).getTime();

  if (elapsedMs < OTP_RESEND_COOLDOWN_MS) {
    const remainingSeconds = Math.ceil((OTP_RESEND_COOLDOWN_MS - elapsedMs) / 1000);
    throw new ApiError(429, `Please wait ${remainingSeconds} seconds before resending OTP`);
  }
}

async function clearIncomingRefreshToken(req: Request, res: Response): Promise<void> {
  const incoming = req.cookies?.refreshToken as string | undefined;
  if (!incoming) return;
  const [incomingId, incomingTokenString] = incoming.split(".", 2);
  if (incomingId && incomingTokenString) {
    const incomingHash = hashToken(incomingTokenString);
    await RefreshToken.deleteMany({
      $or: [{ tokenId: incomingId }, { tokenHash: incomingHash }],
    }).catch(() => {});
  }
  res.clearCookie("refreshToken", refreshTokenOptions);
}
export const registerUser = asyncHandler(async (req: Request, res: Response) => {
  const { firstName, lastName, email, phone, password, confirmPassword } =
    req.body as RegisterInput;
  if (
    [firstName, lastName, password, confirmPassword].some(
      (field) => !field || String(field).trim() === ""
    )
  ) {
    throw new ApiError(400, "First name, last name, password and confirm password are required");
  }
  if (!email && !phone) {
    throw new ApiError(400, "Either email or phone is required");
  }

  if (email && phone) {
    throw new ApiError(400, "Provide either email or phone, not both");
  }

  if (password !== confirmPassword) {
    throw new ApiError(400, "Password and confirm password do not match");
  }
  const normalizedEmail = normalizeEmail(email);
  const normalizedPhone = normalizePhone(phone);
  if (!normalizedEmail && !normalizedPhone) {
    throw new ApiError(400, "Please provide a valid email or phone");
  }

  const otpDestination = resolveRegisterOtpDestination(normalizedEmail, normalizedPhone);

  const orConditions: Array<{ email?: string; phone?: string }> = [];
  if (normalizedEmail) orConditions.push({ email: normalizedEmail });
  if (normalizedPhone) orConditions.push({ phone: normalizedPhone });
  const existingUsers = await User.find({ $or: orConditions }).select("_id isVerified");
  if (existingUsers.some((candidate: { isVerified: boolean }) => candidate.isVerified)) {
    throw new ApiError(409, "User already exists");
  }
  if (existingUsers.length > 0) {
    const staleIds = existingUsers
      .filter((candidate: { isVerified: boolean }) => !candidate.isVerified)
      .map((candidate: { _id: unknown }) => candidate._id);
    if (staleIds.length > 0) {
      await RefreshToken.deleteMany({ userId: { $in: staleIds } });
      await User.deleteMany({ _id: { $in: staleIds } });
    }
  }
  await clearIncomingRefreshToken(req, res);
  const { otp: verificationOtp, otpHash, otpExpiry } = generateFourDigitOtp(10);
  let user: any;
  try {
    user = await User.create({
      firstName: String(firstName).trim(),
      lastName: String(lastName).trim(),
      email: normalizedEmail,
      phone: normalizedPhone,
      password,
      verificationOtpHash: otpHash,
      verificationOtpExpiry: otpExpiry,
      verificationOtpAttempts: 0,
      isVerified: false,
    });
  } catch (error: any) {
    if (error?.code === 11000) {
      throw new ApiError(409, "User already exists");
    }
    throw error;
  }

  await dispatchOtp(otpDestination, verificationOtp, "verification");
  user.verificationOtpSentAt = new Date();
  await user.save();

  const publicUser = await User.findById(user._id).select(PUBLIC_USER_SELECT);
  if (!publicUser) {
    throw new ApiError(500, "Something went wrong while registering user");
  }
  const responseData: Record<string, unknown> = {
    user: publicUser,
    requiresVerification: true,
    otpChannel: otpDestination.channel,
    otpSentTo: maskOtpDestination(otpDestination),
  };
  if (!isProduction()) {
    responseData.verificationOtp = verificationOtp;
  }
  return res
    .status(201)
    .json(new ApiResponse(201, responseData, "User registered successfully. Verify account first"));
});

export const loginUser = asyncHandler(async (req: Request, res: Response) => {
  const { identifier, password } = req.body as LoginInput;
  if ([identifier, password].some((field) => !field || String(field).trim() === "")) {
    throw new ApiError(400, "Identifier and password are required");
  }
  const query = buildIdentifierQuery(identifier);
  if (!query.email && !query.phone) {
    throw new ApiError(400, "Invalid identifier");
  }
  const user = await User.findOne(query);
  if (!user) {
    throw new ApiError(401, "Invalid credentials");
  }
  const passwordValid = await user.isPasswordValid(password);
  if (!passwordValid) {
    throw new ApiError(401, "Invalid credentials");
  }
  let verificationOtp: string | undefined;
  if (!user.isVerified) {
    const otpDestination = resolveOtpDestinationFromQuery(query, user);
    ensureResendCooldown(user.verificationOtpSentAt);
    const otpData = generateFourDigitOtp(10);
    user.verificationOtpHash = otpData.otpHash;
    user.verificationOtpExpiry = otpData.otpExpiry;
    user.verificationOtpAttempts = 0;
    verificationOtp = otpData.otp;
    await user.save();
    await dispatchOtp(otpDestination, verificationOtp, "verification");
    user.verificationOtpSentAt = new Date();
    await user.save();
    await clearIncomingRefreshToken(req, res);
    const responseData: Record<string, unknown> = {
      requiresVerification: true,
      otpChannel: otpDestination.channel,
      otpSentTo: maskOtpDestination(otpDestination),
    };
    if (!isProduction()) {
      responseData.verificationOtp = verificationOtp;
    }
    return res
      .status(403)
      .json(new ApiResponse(403, responseData, "Account not verified. Verify OTP first"));
  }
  await clearIncomingRefreshToken(req, res);
  const { tokenId, combined, tokenHash } = generateRefreshToken();
  await RefreshToken.create({
    userId: user._id,
    tokenId,
    tokenHash,
    createdAt: new Date(),
    expiresAt: new Date(Date.now() + REFRESH_TOKEN_TTL_MS),
  });
  const accessToken = generateAccessToken({
    _id: user._id.toString(),
    email: user.email,
    phone: user.phone,
  });
  const publicUser = await User.findById(user._id).select(PUBLIC_USER_SELECT);
  if (!publicUser) {
    throw new ApiError(500, "Something went wrong while logging in");
  }
  return res
    .status(200)
    .cookie("refreshToken", combined, refreshTokenOptions)
    .json(new ApiResponse(200, { user: publicUser, accessToken }, "Logged in successfully"));
});
export const logoutUser = asyncHandler(async (req: Request, res: Response) => {
  const incoming = req.cookies?.refreshToken as string | undefined;
  if (!incoming) {
    return res
      .status(200)
      .clearCookie("refreshToken", refreshTokenOptions)
      .json(new ApiResponse(200, {}, "User is already logged out"));
  }
  const [tokenId, tokenString] = incoming.split(".", 2);
  if (!tokenId || !tokenString) {
    return res
      .status(200)
      .clearCookie("refreshToken", refreshTokenOptions)
      .json(new ApiResponse(200, {}, "User is already logged out"));
  }
  const incomingHash = hashToken(tokenString);
  await RefreshToken.deleteMany({
    $or: [{ tokenId }, { tokenHash: incomingHash }],
  }).catch(() => {});
  return res
    .status(200)
    .clearCookie("refreshToken", refreshTokenOptions)
    .json(new ApiResponse(200, {}, "User logged out successfully"));
});
export const refreshAccessToken = asyncHandler(async (req: Request, res: Response) => {
  const incoming = req.cookies?.refreshToken as string | undefined;
  if (!incoming) {
    throw new ApiError(401, "No refresh token provided");
  }
  const [tokenId, tokenString] = incoming.split(".", 2);
  if (!tokenId || !tokenString) {
    res.clearCookie("refreshToken", refreshTokenOptions);
    throw new ApiError(401, "Invalid token format");
  }
  const tokenHash = hashToken(tokenString);
  const existingToken = await RefreshToken.findOneAndDelete({
    tokenId,
    tokenHash,
    expiresAt: { $gt: new Date() },
  });
  if (!existingToken) {
    const reusedToken = await RefreshToken.findOne({ tokenHash });
    if (reusedToken) {
      await RefreshToken.deleteMany({ userId: reusedToken.userId });
    }
    res.clearCookie("refreshToken", refreshTokenOptions);
    throw new ApiError(401, "Invalid or reused refresh token");
  }
  const user = await User.findById(existingToken.userId);
  if (!user) {
    await RefreshToken.deleteMany({ userId: existingToken.userId });
    res.clearCookie("refreshToken", refreshTokenOptions);
    throw new ApiError(401, "User not found for refresh token");
  }
  if (!user.isVerified) {
    await RefreshToken.deleteMany({ userId: existingToken.userId });
    res.clearCookie("refreshToken", refreshTokenOptions);
    throw new ApiError(403, "Account not verified");
  }
  const { tokenId: newId, combined: newCombined, tokenHash: newHash } = generateRefreshToken();
  await RefreshToken.create({
    userId: existingToken.userId,
    tokenId: newId,
    tokenHash: newHash,
    createdAt: new Date(),
    expiresAt: new Date(Date.now() + REFRESH_TOKEN_TTL_MS),
  });
  const accessToken = generateAccessToken({
    _id: user._id.toString(),
    email: user.email,
    phone: user.phone,
  });
  const publicUser = await User.findById(user._id).select(PUBLIC_USER_SELECT);
  if (!publicUser) {
    throw new ApiError(500, "Something went wrong while fetching user data");
  }
  return res
    .status(200)
    .cookie("refreshToken", newCombined, refreshTokenOptions)
    .json(new ApiResponse(200, { user: publicUser, accessToken }, "Token refreshed successfully"));
});
export const me = asyncHandler(async (req: Request, res: Response) => {
  const { user } = req as Request & { user?: unknown };
  if (!user) {
    throw new ApiError(401, "No user in request");
  }
  return res.status(200).json(new ApiResponse(200, user, "User fetched successfully"));
});
export const VerifyUserEmail = asyncHandler(async (req: Request, res: Response) => {
  const { identifier, otp } = req.body as VerifyOtpInput;
  if (!identifier || !otp) {
    throw new ApiError(400, "Identifier and OTP are required");
  }
  if (!/^\d{4}$/.test(otp)) {
    throw new ApiError(400, "OTP must be 4 digits");
  }
  const query = buildIdentifierQuery(identifier);
  if (!query.email && !query.phone) {
    throw new ApiError(400, "Invalid identifier");
  }
  const user = await User.findOne(query);
  if (!user) {
    throw new ApiError(404, "User not found");
  }
  if (!user.verificationOtpHash || !user.verificationOtpExpiry) {
    if (user.isVerified) {
      return res.status(200).json(new ApiResponse(200, {}, "Account already verified"));
    }
    throw new ApiError(400, "No verification OTP found");
  }
  if (user.verificationOtpAttempts >= MAX_OTP_ATTEMPTS) {
    user.verificationOtpHash = undefined;
    user.verificationOtpExpiry = undefined;
    user.verificationOtpAttempts = 0;
    await user.save();
    throw new ApiError(429, "Too many invalid OTP attempts. Request a new OTP");
  }
  if (user.verificationOtpExpiry < new Date()) {
    user.verificationOtpHash = undefined;
    user.verificationOtpExpiry = undefined;
    user.verificationOtpAttempts = 0;
    await user.save();
    throw new ApiError(400, "Verification OTP expired");
  }
  if (!safeCompareHash(user.verificationOtpHash, hashToken(otp))) {
    user.verificationOtpAttempts += 1;
    await user.save();
    throw new ApiError(400, "Invalid OTP");
  }
  user.isVerified = true;
  user.verificationOtpHash = undefined;
  user.verificationOtpExpiry = undefined;
  user.verificationOtpSentAt = undefined;
  user.verificationOtpAttempts = 0;
  await user.save();
  return res.status(200).json(new ApiResponse(200, {}, "Email/phone verified successfully"));
});

export const resendVerificationOtp = asyncHandler(async (req: Request, res: Response) => {
  const { identifier } = req.body as ResendOtpInput;

  if (!identifier || String(identifier).trim() === "") {
    throw new ApiError(400, "Identifier is required");
  }

  const query = buildIdentifierQuery(identifier);
  if (!query.email && !query.phone) {
    throw new ApiError(400, "Invalid identifier");
  }

  const user = await User.findOne(query);
  if (!user) {
    return res
      .status(200)
      .json(new ApiResponse(200, {}, "If this account exists, OTP has been sent"));
  }

  if (user.isVerified) {
    throw new ApiError(400, "Account already verified");
  }

  ensureResendCooldown(user.verificationOtpSentAt);

  const otpDestination = resolveOtpDestinationFromQuery(query, user);
  const { otp, otpHash, otpExpiry } = generateFourDigitOtp(10);
  user.verificationOtpHash = otpHash;
  user.verificationOtpExpiry = otpExpiry;
  user.verificationOtpAttempts = 0;
  await user.save();

  await dispatchOtp(otpDestination, otp, "verification");
  user.verificationOtpSentAt = new Date();
  await user.save();

  const responseData: Record<string, unknown> = {
    requiresVerification: true,
    otpChannel: otpDestination.channel,
    otpSentTo: maskOtpDestination(otpDestination),
  };

  if (!isProduction()) {
    responseData.verificationOtp = otp;
  }

  return res
    .status(200)
    .json(new ApiResponse(200, responseData, "Verification OTP resent successfully"));
});

export const requestPasswordResetOtp = asyncHandler(async (req: Request, res: Response) => {
  const { identifier } = req.body as RequestResetOtpInput;
  if (!identifier || String(identifier).trim() === "") {
    throw new ApiError(400, "Identifier is required");
  }
  const query = buildIdentifierQuery(identifier);
  if (!query.email && !query.phone) {
    throw new ApiError(400, "Invalid identifier");
  }
  const user = await User.findOne(query);
  if (!user) {
    return res
      .status(200)
      .json(new ApiResponse(200, {}, "If this account exists, OTP has been sent"));
  }

  ensureResendCooldown(user.resetPasswordOtpSentAt);

  const { otp, otpHash, otpExpiry } = generateFourDigitOtp(10);
  const otpDestination = resolveOtpDestinationFromQuery(query, user);
  user.resetPasswordOtpHash = otpHash;
  user.resetPasswordOtpExpiry = otpExpiry;
  user.resetPasswordOtpAttempts = 0;
  await user.save();
  await dispatchOtp(otpDestination, otp, "reset-password");
  user.resetPasswordOtpSentAt = new Date();
  await user.save();
  const responseData: Record<string, unknown> = {};
  responseData.otpChannel = otpDestination.channel;
  responseData.otpSentTo = maskOtpDestination(otpDestination);
  if (!isProduction()) {
    responseData.resetPasswordOtp = otp;
  }
  return res
    .status(200)
    .json(new ApiResponse(200, responseData, "Password reset OTP generated successfully"));
});
export const resetPasswordWithOtp = asyncHandler(async (req: Request, res: Response) => {
  const { identifier, otp, newPassword, confirmPassword } = req.body as ResetPasswordInput;
  if (!identifier || !otp || !newPassword || !confirmPassword) {
    throw new ApiError(400, "Identifier, OTP, newPassword and confirmPassword are required");
  }
  if (newPassword !== confirmPassword) {
    throw new ApiError(400, "Password and confirm password do not match");
  }
  if (!/^\d{4}$/.test(otp)) {
    throw new ApiError(400, "OTP must be 4 digits");
  }
  const query = buildIdentifierQuery(identifier);
  if (!query.email && !query.phone) {
    throw new ApiError(400, "Invalid identifier");
  }
  const user = await User.findOne(query);
  if (!user) {
    throw new ApiError(404, "User not found");
  }
  if (!user.resetPasswordOtpHash || !user.resetPasswordOtpExpiry) {
    throw new ApiError(400, "No password reset OTP found");
  }
  if (user.resetPasswordOtpAttempts >= MAX_OTP_ATTEMPTS) {
    user.resetPasswordOtpHash = undefined;
    user.resetPasswordOtpExpiry = undefined;
    user.resetPasswordOtpAttempts = 0;
    await user.save();
    throw new ApiError(429, "Too many invalid OTP attempts. Request a new OTP");
  }
  if (user.resetPasswordOtpExpiry < new Date()) {
    user.resetPasswordOtpHash = undefined;
    user.resetPasswordOtpExpiry = undefined;
    user.resetPasswordOtpAttempts = 0;
    await user.save();
    throw new ApiError(400, "Password reset OTP expired");
  }
  if (!safeCompareHash(user.resetPasswordOtpHash, hashToken(otp))) {
    user.resetPasswordOtpAttempts += 1;
    await user.save();
    throw new ApiError(400, "Invalid OTP");
  }
  user.password = newPassword;
  user.resetPasswordOtpHash = undefined;
  user.resetPasswordOtpExpiry = undefined;
  user.resetPasswordOtpSentAt = undefined;
  user.resetPasswordOtpAttempts = 0;
  await user.save();
  await RefreshToken.deleteMany({ userId: user._id });
  res.clearCookie("refreshToken", refreshTokenOptions);
  return res.status(200).json(new ApiResponse(200, {}, "Password reset successfully"));
});
export const googleCallbackController: RequestHandler = asyncHandler(
  async (req: Request, res: Response) => {
  const authUser = req.user as { id?: string; email?: string; firstName?: string; lastName?: string };
  let user = authUser?.id ? await User.findById(authUser.id) : null;
  if (!user && authUser?.email) {
    user = await User.findOne({ email: authUser.email.toLowerCase() });
  }
  if (!user && authUser?.email) {
    user = await User.create({
      firstName: authUser.firstName || "Google",
      lastName: authUser.lastName || "User",
      email: authUser.email.toLowerCase(),
      password: crypto.randomBytes(16).toString("hex"),
      isVerified: true,
    });
  }
  if (!user) {
    throw new ApiError(401, "Google authentication failed");
  }
  await clearIncomingRefreshToken(req, res);
  const { tokenId, combined, tokenHash } = generateRefreshToken();
  await RefreshToken.create({
    userId: user._id,
    tokenId,
    tokenHash,
    createdAt: new Date(),
    expiresAt: new Date(Date.now() + REFRESH_TOKEN_TTL_MS),
  });
  const publicUser = await User.findById(user._id).select(PUBLIC_USER_SELECT);
  const accessToken = generateAccessToken({
    _id: user._id.toString(),
    email: user.email,
    phone: user.phone,
  });
    return res
      .status(200)
      .cookie("refreshToken", combined, refreshTokenOptions)
      .json(new ApiResponse(200, { user: publicUser, accessToken }, "Google login successful"));
  }
);