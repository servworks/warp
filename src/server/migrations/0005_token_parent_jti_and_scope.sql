ALTER TABLE "auth_tokens" ADD COLUMN "parent_jti" TEXT;
ALTER TABLE "auth_tokens" ADD COLUMN "admin" INTEGER NOT NULL DEFAULT 0;
ALTER TABLE "auth_tokens" ADD COLUMN "permissions_json" TEXT;
CREATE INDEX IF NOT EXISTS "auth_tokens_by_parent_jti_idx" ON "auth_tokens" ("parent_jti");
