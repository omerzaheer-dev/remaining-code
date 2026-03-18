import mongoose, { CallbackWithoutResultAndOptionalError, Document, Model, Schema } from "mongoose";
import bcrypt from "bcrypt";
import Jwt from "jsonwebtoken";
import type { JwtPayload, Secret, SignOptions } from "jsonwebtoken";
import { ApiError } from "../utils/ApiError.ts";

declare const process: { env: Record<string, string | undefined> };

const REFRESH_TOKEN_TTL_MS = 3 * 24 * 60 * 60 * 1000;

export interface IRefreshToken extends Document {
  userId: mongoose.Types.ObjectId;
  tokenId: string;
  tokenHash: string;
  createdAt: Date;
  expiresAt: Date;
}

const refreshTokenSchema = new Schema<IRefreshToken>(
  {
    userId: {
      type: Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },
    tokenId: {
      type: String,
      required: true,
      unique: true,
      index: true,
    },
    tokenHash: {
      type: String,
      required: true,
      unique: true,
      index: true,
    },
    createdAt: {
      type: Date,
      required: true,
      default: Date.now,
    },
    expiresAt: {
      type: Date,
      required: true,
      default: () => new Date(Date.now() + REFRESH_TOKEN_TTL_MS),
      index: true,
    },
  },
  {
    versionKey: false,
  }
);

refreshTokenSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

export interface IUser extends Document {
  _id: mongoose.Types.ObjectId;
  firstName: string;
  lastName: string;
  email?: string;
  phone?: string;
  password: string;
  isVerified: boolean;
  verificationOtpHash?: string;
  verificationOtpExpiry?: Date;
  verificationOtpSentAt?: Date;
  verificationOtpAttempts: number;
  resetPasswordOtpHash?: string;
  resetPasswordOtpExpiry?: Date;
  resetPasswordOtpSentAt?: Date;
  resetPasswordOtpAttempts: number;
  createdAt?: Date;
  updatedAt?: Date;
  isPasswordValid(password: string): Promise<boolean>;
  generateAccessToken(): string;
  verifyAccessToken(token: string): JwtPayload | string | null;
}

const userSchema = new Schema<IUser>(
  {
    firstName: {
      type: String,
      required: true,
      trim: true,
      minlength: 2,
      maxlength: 50,
    },
    lastName: {
      type: String,
      required: true,
      trim: true,
      minlength: 2,
      maxlength: 50,
    },
    email: {
      type: String,
      trim: true,
      lowercase: true,
      unique: true,
      sparse: true,
    },
    phone: {
      type: String,
      trim: true,
      unique: true,
      sparse: true,
    },
    password: {
      type: String,
      required: true,
      minlength: 8,
      maxlength: 100,
      trim: true,
    },
    isVerified: {
      type: Boolean,
      default: false,
    },
    verificationOtpHash: {
      type: String,
      default: null,
    },
    verificationOtpExpiry: {
      type: Date,
      default: null,
    },
    verificationOtpSentAt: {
      type: Date,
      default: null,
    },
    verificationOtpAttempts: {
      type: Number,
      default: 0,
      min: 0,
      max: 10,
    },
    resetPasswordOtpHash: {
      type: String,
      default: null,
    },
    resetPasswordOtpExpiry: {
      type: Date,
      default: null,
    },
    resetPasswordOtpSentAt: {
      type: Date,
      default: null,
    },
    resetPasswordOtpAttempts: {
      type: Number,
      default: 0,
      min: 0,
      max: 10,
    },
  },
  {
    timestamps: true,
  }
);

userSchema.pre<IUser>("validate", function (this: IUser, next: CallbackWithoutResultAndOptionalError) {
  if (!this.email && !this.phone) {
    return next(new ApiError(400, "Either email or phone is required"));
  }
  next();
});

userSchema.pre<IUser>("save", async function (this: IUser, next: CallbackWithoutResultAndOptionalError) {
  if (!(this as any).isModified("password")) return next();
  const salt = await bcrypt.genSalt(10);
  this.password = await bcrypt.hash(this.password, salt);
  next();
});

userSchema.methods.isPasswordValid = async function (password: string): Promise<boolean> {
  if (!this.password) return false;
  return bcrypt.compare(password, this.password);
};

userSchema.methods.generateAccessToken = function (this: IUser): string {
  const secret = process.env.JWT_ACCESS_SECRET;
  if (!secret) {
    throw new ApiError(500, "JWT_ACCESS_SECRET is not defined");
  }
  const expiresInEnv = process.env.ACCESS_TOKEN_EXPIRY ?? "15m";
  const expiresIn: SignOptions["expiresIn"] = /^\d+$/.test(expiresInEnv)
    ? Number(expiresInEnv)
    : (expiresInEnv as `${number}${"s" | "m" | "h" | "d"}`);

  const payload = {
    _id: this._id?.toString?.() ?? this._id,
    email: this.email,
    phone: this.phone,
  };

  return Jwt.sign(payload, secret as Secret, { expiresIn });
};

userSchema.methods.verifyAccessToken = function (token: string): JwtPayload | string | null {
  const secret = process.env.JWT_ACCESS_SECRET as Secret | undefined;
  if (!secret) throw new ApiError(500, "JWT_ACCESS_SECRET is not defined");
  try {
    return Jwt.verify(token, secret);
  } catch {
    return null;
  }
};

export const User: Model<IUser> =
  mongoose.models.User || mongoose.model<IUser>("User", userSchema);

export const RefreshToken: Model<IRefreshToken> =
  mongoose.models.RefreshToken || mongoose.model<IRefreshToken>("RefreshToken", refreshTokenSchema);