import { z } from "zod";

const emailSchema = z.string().trim().email({ message: "Please provide a valid email." });

const phoneSchema = z
  .string()
  .trim()
  .regex(/^\+?[0-9]{8,15}$/, { message: "Please provide a valid phone number." });

const passwordSchema = z
  .string()
  .min(8, { message: "Password must be at least 8 characters." })
  .max(100, { message: "Password must not exceed 100 characters." })
  .regex(/^(?=.*[A-Za-z])(?=.*\d).+$/, {
    message: "Password must contain at least one letter and one number.",
  });

const otpSchema = z.string().regex(/^\d{4}$/, { message: "OTP must be exactly 4 digits." });

const identifierSchema = z
  .string()
  .trim()
  .min(1, { message: "Identifier is required." })
  .refine((value: string) => value.includes("@") || /^\+?[0-9]{8,15}$/.test(value), {
    message: "Identifier must be a valid email or phone number.",
  });

export const registerSchema = z
  .object({
    firstName: z
      .string()
      .trim()
      .min(2, { message: "First name must be at least 2 characters." })
      .max(50, { message: "First name must not exceed 50 characters." }),
    lastName: z
      .string()
      .trim()
      .min(2, { message: "Last name must be at least 2 characters." })
      .max(50, { message: "Last name must not exceed 50 characters." }),
    email: emailSchema.optional(),
    phone: phoneSchema.optional(),
    password: passwordSchema,
    confirmPassword: z.string(),
  })
  .refine((data: { email?: string; phone?: string }) => Boolean(data.email || data.phone), {
    message: "Either email or phone is required.",
    path: ["email"],
  })
  .refine((data: { email?: string; phone?: string }) => !(data.email && data.phone), {
    message: "Provide either email or phone, not both.",
    path: ["phone"],
  })
  .refine((data: { password: string; confirmPassword: string }) => data.password === data.confirmPassword, {
    message: "Password and confirm password do not match.",
    path: ["confirmPassword"],
  });

export type RegisterInput = z.infer<typeof registerSchema>;

export const loginSchema = z.object({
  identifier: identifierSchema,
  password: passwordSchema,
});

export type LoginInput = z.infer<typeof loginSchema>;

export const verifyOtpSchema = z.object({
  identifier: identifierSchema,
  otp: otpSchema,
});

export type VerifyOtpInput = z.infer<typeof verifyOtpSchema>;

export const requestResetOtpSchema = z.object({
  identifier: identifierSchema,
});

export type RequestResetOtpInput = z.infer<typeof requestResetOtpSchema>;

export const resendOtpSchema = z.object({
  identifier: identifierSchema,
});

export type ResendOtpInput = z.infer<typeof resendOtpSchema>;

export const resetPasswordSchema = z
  .object({
    identifier: identifierSchema,
    otp: otpSchema,
    newPassword: passwordSchema,
    confirmPassword: z.string(),
  })
  .refine((data: { newPassword: string; confirmPassword: string }) => data.newPassword === data.confirmPassword, {
    message: "Password and confirm password do not match.",
    path: ["confirmPassword"],
  });

export type ResetPasswordInput = z.infer<typeof resetPasswordSchema>;