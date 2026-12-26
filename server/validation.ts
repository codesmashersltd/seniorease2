import { z } from "zod";
import type { Request, Response, NextFunction } from "express";

export const userRoleSchema = z.enum(["admin", "staff", "user"]);

export const signupSchema = z
  .object({
    name: z.string().trim().min(2, "Name must be at least 2 characters").max(120),
    email: z.string().trim().email("Please enter a valid email address").max(254).transform((v) => v.toLowerCase()),
    password: z.string().min(8, "Password must be at least 8 characters").max(128),
    phone: z.string().trim().max(40).optional().default(""),
    address: z.string().trim().max(240).optional().default(""),
    city: z.string().trim().max(100).optional().default(""),
    postcode: z.string().trim().max(20).optional().default(""),
    plan: z.string().trim().max(80).optional().default("Essential Care"),
    price: z.string().trim().max(30).optional().default("£9.99"),
  })
  .strict();

export const loginSchema = z
  .object({
    identifier: z.string().trim().min(1, "Email or Customer ID is required").max(254),
    password: z.string().min(1, "Password is required").max(128),
  })
  .strict();

export const bootstrapAdminSchema = z
  .object({
    name: z.string().trim().min(2, "Name must be at least 2 characters").max(120).default("Administrator"),
    email: z.string().trim().email("Please enter a valid email address").max(254).transform((v) => v.toLowerCase()),
    password: z.string().min(10, "Admin password must be at least 10 characters").max(128),
  })
  .strict();

export const changePasswordSchema = z
  .object({
    currentPassword: z.string().min(1, "Current password is required").max(128),
    newPassword: z.string().min(8, "New password must be at least 8 characters").max(128),
  })
  .strict();

export const passwordResetRequestSchema = z
  .object({
    email: z.string().trim().email("Please enter a valid email address").max(254).transform((v) => v.toLowerCase()),
  })
  .strict();

export const passwordResetConfirmSchema = z
  .object({
    token: z.string().trim().min(16, "Invalid reset token").max(256),
    newPassword: z.string().min(8, "New password must be at least 8 characters").max(128),
  })
  .strict();

export const idParamSchema = z
  .object({
    id: z.string().trim().min(1).max(128).regex(/^[a-zA-Z0-9_-]+$/, "Invalid identifier format"),
  })
  .strict();

export const recordQuerySchema = z
  .object({
    type: z.enum(["ticket", "note", "subscription", "invoice"]).optional(),
    status: z.string().trim().max(40).optional(),
    limit: z.coerce.number().int().min(1).max(100).optional().default(50),
  })
  .strict();

export const createRecordSchema = z
  .object({
    type: z.enum(["ticket", "note", "subscription", "invoice"]).default("ticket"),
    title: z.string().trim().min(1, "Title is required").max(180),
    body: z.string().trim().max(4000).optional().default(""),
    status: z.enum(["Open", "Pending", "In Progress", "Resolved", "Closed", "Active", "Pending Cancellation"]).optional().default("Open"),
  })
  .strict();

export const updateRecordSchema = z
  .object({
    title: z.string().trim().min(1).max(180).optional(),
    body: z.string().trim().max(4000).optional(),
    status: z.enum(["Open", "Pending", "In Progress", "Resolved", "Closed", "Active", "Pending Cancellation"]).optional(),
  })
  .strict();

export const adminUsersQuerySchema = z
  .object({
    role: userRoleSchema.optional(),
    search: z.string().trim().max(120).optional(),
    limit: z.coerce.number().int().min(1).max(200).optional().default(100),
  })
  .strict();

export const adminUpdateRoleSchema = z
  .object({
    role: userRoleSchema,
  })
  .strict();

export const adminUpdateStatusSchema = z
  .object({
    status: z.enum(["Active", "Pending Cancellation", "Suspended", "Deactivated"]),
    reason: z.string().trim().max(400).optional().default(""),
  })
  .strict();

export const adminResetPasswordSchema = z
  .object({
    newPassword: z.string().min(8, "Password must be at least 8 characters").max(128).optional(),
  })
  .strict();

export const checkoutSchema = z
  .object({
    planPrice: z.union([z.string().trim().max(30), z.number().positive().max(10000)]),
    planName: z.string().trim().min(1).max(120),
    customerEmail: z.string().trim().email("Valid email required").max(254).transform((v) => v.toLowerCase()),
    customerId: z.string().trim().max(64).optional(),
    fullName: z.string().trim().max(120).optional(),
    phone: z.string().trim().max(40).optional(),
    address: z.string().trim().max(240).optional(),
    city: z.string().trim().max(100).optional(),
    postcode: z.string().trim().max(20).optional(),
    paymentMethod: z.enum(["bacs", "card"]).optional().default("bacs"),
    hasFreeTrial: z.boolean().optional().default(false),
  })
  .strip();

export const sendWelcomeEmailSchema = z
  .object({
    email: z.string().trim().email("Valid email required").max(254).transform((v) => v.toLowerCase()),
    name: z.string().trim().max(120).optional(),
    phone: z.string().trim().max(40).optional(),
    address: z.string().trim().max(240).optional(),
    city: z.string().trim().max(100).optional(),
    postcode: z.string().trim().max(20).optional(),
    customerId: z.string().trim().max(64).optional(),
    planName: z.string().trim().max(120).optional().default("Senior Ease Membership"),
    planPrice: z.string().trim().max(30).optional().default("£17.99"),
    invoiceUrl: z.string().url().max(2000).optional(),
  })
  .strict();

function formatZodError(err: z.ZodError) {
  return err.issues.map((issue) => ({
    field: issue.path.join(".") || "input",
    message: issue.message,
  }));
}

export function validateBody<T extends z.ZodTypeAny>(schema: T) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const result = schema.safeParse(req.body ?? {});
    if (!result.success) {
      res.status(400).json({
        error: result.error.issues[0]?.message || "Invalid request body.",
        details: formatZodError(result.error),
      });
      return;
    }
    req.body = result.data;
    next();
  };
}

export function validateQuery<T extends z.ZodTypeAny>(schema: T) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const result = schema.safeParse(req.query ?? {});
    if (!result.success) {
      res.status(400).json({
        error: result.error.issues[0]?.message || "Invalid query parameters.",
        details: formatZodError(result.error),
      });
      return;
    }
    (req as any).validatedQuery = result.data;
    next();
  };
}

export function validateParams<T extends z.ZodTypeAny>(schema: T) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const result = schema.safeParse(req.params ?? {});
    if (!result.success) {
      res.status(400).json({
        error: result.error.issues[0]?.message || "Invalid URL parameter.",
        details: formatZodError(result.error),
      });
      return;
    }
    req.params = result.data as any;
    next();
  };
}
