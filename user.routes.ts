import { Router } from "express";
import { verifyAccessToken } from "./auth.middleware.ts";
import {
  loginUser,
  logoutUser,
  me,
  refreshAccessToken,
  registerUser,
  requestPasswordResetOtp,
  resendVerificationOtp,
  resetPasswordWithOtp,
  VerifyUserEmail,
} from "./user.controller.ts";
import {
  loginSchema,
  registerSchema,
  requestResetOtpSchema,
  resendOtpSchema,
  resetPasswordSchema,
  verifyOtpSchema,
} from "./user.schema.ts";
import { validate } from "./validate.ts";

const router = Router();

router.post("/register", validate(registerSchema), registerUser);

router.post("/login", validate(loginSchema), loginUser);

router.post("/verify-otp", validate(verifyOtpSchema), VerifyUserEmail);

router.post("/resend-otp", validate(resendOtpSchema), resendVerificationOtp);

router.post("/forgot-password/request-otp", validate(requestResetOtpSchema), requestPasswordResetOtp);

router.post("/forgot-password/reset", validate(resetPasswordSchema), resetPasswordWithOtp);

router.get("/google/test", (_req, res) => {
  res
    .type("html")
    .send(`<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Google Auth Test</title>
    <style>
      body { font-family: Arial, sans-serif; display: flex; align-items: center; justify-content: center; height: 100vh; margin: 0; background-color: #f4f6fb; }
      .card { padding: 2rem; border-radius: 12px; background: #fff; box-shadow: 0 10px 35px rgba(0,0,0,0.08); text-align: center; }
      .google-btn { display: inline-flex; align-items: center; justify-content: center; gap: 0.5rem; text-decoration: none; border-radius: 999px; background: #4285f4; color: #fff; font-size: 1rem; padding: 0.85rem 1.5rem; transition: background 0.2s ease; }
      .google-btn:hover { background: #2f6ae0; }
    </style>
  </head>
  <body>
    <div class="card">
      <h1>Test Google Sign-In</h1>
      <p>Click the button below to launch the real Google OAuth flow.</p>
      <a class="google-btn" href="/api/auth/google">Continue with Google</a>
    </div>
  </body>
</html>`);
});

router.post("/logout", logoutUser);

router.post("/refresh", refreshAccessToken);

router.get("/me", verifyAccessToken, me);

export default router;