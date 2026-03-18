import { z, ZodError } from "zod";
import type { RequestHandler } from "express";
import { ApiError } from "../utils/ApiError.ts";

export const validate = (schema: z.ZodType<any>): RequestHandler => {
  return (req, res, next) => {
    try {
      const payload: Record<string, any> = { ...(req.body ?? {}) };
      if ((req as any).file) {
        payload.file = (req as any).file;
      }
      if (req.files && typeof req.files === "object" && !Array.isArray(req.files)) {
        payload.__files = req.files; // keep full files object if you want it
        // Map first profilePicture into payload.file so zod fileSchema can validate it
        if ((req.files as any).profilePicture && Array.isArray((req.files as any).profilePicture)) {
          payload.file = (req.files as any).profilePicture[0];
        }
      }
      if (Array.isArray(req.files)) {
        payload.__files = req.files;
        if ((req.files as any).length > 0) payload.file = (req.files as any)[0];
      }
      const result = schema.safeParse(payload);

      if (!result.success) {
        const zerr = result.error as ZodError;
        const combined = zerr.issues
          .map((issue) => {
            const field = issue.path && issue.path.length ? issue.path.join(".") : "_";
            return `${field}: ${issue.message}`;
          })
          .join("; ");
        return next(new ApiError(400, combined || "Validation Error"));
      }
      req.body = result.data;
      return next();
    } catch (err) {
      return next(err);
    }
  };
};

export default validate;