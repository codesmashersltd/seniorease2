import { sqliteTable, text, integer } from "drizzle-orm/sqlite-core";
export const users = sqliteTable("users", {
    id: text("id").primaryKey(),
    customerId: text("customer_id").notNull().unique(),
    email: text("email").notNull().unique(),
    name: text("name").notNull(),
    phone: text("phone").notNull().default(""),
    address: text("address").notNull().default(""),
    city: text("city").notNull().default(""),
    postcode: text("postcode").notNull().default(""),
    passwordHash: text("password_hash").notNull(),
    role: text("role").$type().notNull().default("user"),
    plan: text("plan").notNull().default("Essential Care"),
    price: text("price").notNull().default("£9.99"),
    status: text("status").notNull().default("Active"),
    statusReason: text("status_reason").notNull().default(""),
    mustChangePassword: integer("must_change_password", { mode: "boolean" }).notNull().default(false),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
});
export const sessions = sqliteTable("sessions", {
    idHash: text("id_hash").primaryKey(),
    userId: text("user_id")
        .notNull()
        .references(() => users.id, { onDelete: "cascade" }),
    csrfToken: text("csrf_token").notNull(),
    expiresAt: integer("expires_at").notNull(),
    createdAt: integer("created_at").notNull(),
    lastRefreshedAt: integer("last_refreshed_at").notNull(),
});
export const passwordResets = sqliteTable("password_resets", {
    tokenHash: text("token_hash").primaryKey(),
    userId: text("user_id")
        .notNull()
        .references(() => users.id, { onDelete: "cascade" }),
    expiresAt: integer("expires_at").notNull(),
    usedAt: integer("used_at"),
    createdAt: integer("created_at").notNull(),
});
export const records = sqliteTable("records", {
    id: text("id").primaryKey(),
    ownerId: text("owner_id")
        .notNull()
        .references(() => users.id, { onDelete: "cascade" }),
    customerId: text("customer_id").notNull(),
    type: text("type").notNull().default("ticket"),
    title: text("title").notNull(),
    body: text("body").notNull().default(""),
    status: text("status").notNull().default("Open"),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
});
export const auditLogs = sqliteTable("audit_logs", {
    id: text("id").primaryKey(),
    actorUserId: text("actor_user_id"),
    event: text("event").notNull(),
    targetId: text("target_id"),
    ip: text("ip"),
    createdAt: integer("created_at").notNull(),
});
