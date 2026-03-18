import type { Request, NextFunction, Response } from "express";
import jwt, { type JwtPayload } from "jsonwebtoken";
import { User } from "./models.ts";
import { ApiError } from "../utils/ApiError.ts";
import { asyncHandler } from "../utils/asyncHandler.ts";

declare const process: { env: Record<string, string | undefined> };

export interface AuthenticatedRequest extends Request {
  user?: any;
}

function extractAccessToken(req: Request): string | null {
  const authHeader = req.headers.authorization || (req.headers as any).Authorization;
  if (authHeader && typeof authHeader === "string" && authHeader.startsWith("Bearer ")) {
    return authHeader.replace("Bearer ", "").trim();
  }
  if (req.cookies?.accessToken) {
    return req.cookies.accessToken;
  }
  return null;
}

export const verifyAccessToken = asyncHandler(
  async (req: AuthenticatedRequest, _: Response, next: NextFunction) => {
    const token = extractAccessToken(req);
    if (!token) {
      throw new ApiError(401, "Access token missing");
    }
    const secret = process.env.JWT_ACCESS_SECRET;
    if (!secret) {
      throw new ApiError(500, "Server misconfiguration: missing JWT_ACCESS_SECRET");
    }
    let decoded: JwtPayload | null = null;
    try {
      decoded = jwt.verify(token, secret) as JwtPayload;
    } catch (err: any) {
      if (err.name === "TokenExpiredError") {
        throw new ApiError(403, "Access token expired");
      }
      if (err.name === "JsonWebTokenError") {
        throw new ApiError(403, "Invalid access token");
      }
      throw new ApiError(403, "Unauthorized access");
    }
    const userId = decoded?._id as string | undefined;

    if (!decoded || typeof decoded !== "object" || !userId) {
      throw new ApiError(401, "Malformed token payload");
    }

    const user = await User.findById(userId).select(
      "_id firstName lastName email phone isVerified createdAt updatedAt"
    );

    if (!user) {
      throw new ApiError(403, "User not found or token invalid");
    }

    if (!user.isVerified) {
      throw new ApiError(403, "Account not verified");
    }

    req.user = user;
    next();
  }
);