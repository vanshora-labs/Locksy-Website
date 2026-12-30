import { Redis } from "@upstash/redis"
import { createHash } from "node:crypto"

export const db = () => Redis.fromEnv()
export const digest = (value: string) => createHash("sha256").update(value).digest("hex")
export type Fleet = { fleetId: string; adminToken: string; clientToken: string }
export type Report = { name: string; browser: string; version: number; failed: boolean; seen: number }
type License = {
  id: string
  status: string
  limit_activations: number
  customer_id: string
  expires_at?: string
  activations: { id: string; label: string }[]
}

export class TeamError extends Error {
  constructor(
    message: string,
    public status = 400,
  ) {
    super(message)
  }
}

export function failure(error: unknown) {
  if (error instanceof TeamError)
    return Response.json({ error: error.message }, { status: error.status })
  return Response.json({ error: "The team service is unavailable. Try again shortly." }, { status: 503 })
}

const polarBase = "https://api.polar.sh/v1/"
export async function polar(path: string) {
  if (!process.env.POLAR_ACCESS_TOKEN) throw new TeamError("License service is unavailable.", 503)
  const result = await fetch(polarBase + path, {
    headers: { Authorization: "Bearer " + process.env.POLAR_ACCESS_TOKEN, "Polar-Version": "2026-10" },
    cache: "no-store",
    signal: AbortSignal.timeout(8000),
  })
  if (!result.ok) throw new TeamError("Could not check your license. Please retry.", 503)
  return result.json()
}

export async function license(id: string, cached = false): Promise<License> {
  if (!/^[a-zA-Z0-9-]{1,80}$/.test(id)) throw new TeamError("Invalid license.", 403)
  const cacheKey = "teams:license:" + id
  if (cached) {
    const recent = await db().get<License>(cacheKey)
    if (recent) return recent
  }
  const data = await polar("license-keys/" + id)
  if (
    data.id !== id ||
    data.status !== "granted" ||
    ![15, 50].includes(data.limit_activations) ||
    (data.expires_at && Date.parse(data.expires_at) <= Date.now())
  ) {
    throw new TeamError("An active Team or Business license is required.", 403)
  }
  const result = {
    id,
    status: data.status,
    limit_activations: data.limit_activations,
    customer_id: data.customer_id,
    activations: data.activations.map((a: { id: string; label: string }) => ({
      id: a.id,
      label: a.label,
    })),
  }
  await db().set(cacheKey, result, { ex: 60 })
  return result
}

export async function validateKey(key: string) {
  const result = await fetch(polarBase + "customer-portal/license-keys/validate", {
    method: "POST",
    headers: { "Content-Type": "application/json", "Polar-Version": "2026-10" },
    body: JSON.stringify({ key, organization_id: "8eca6149-7b61-4f81-bf41-05ca846406fd" }),
    signal: AbortSignal.timeout(8000),
  })
  if (!result.ok) throw new TeamError("Check your Team or Business license key.")
  return license((await result.json()).id)
}

export async function worker(path: string, token?: string, body?: object) {
  const base =
    process.env.TEAMS_WORKER_URL ||
    (process.env.NODE_ENV === "development"
      ? "https://locksy-api-staging.vansh-sethi98760.workers.dev"
      : undefined)
  if (!base?.startsWith("https://")) throw new TeamError("Policy service is unavailable.", 503)
  const response = await fetch(new URL(path, base), {
    method: body ? (token ? "PUT" : "POST") : "GET",
    headers: {
      "Content-Type": "application/json",
      ...(token
        ? { Authorization: "Bearer " + token }
        : { "X-Signup-Secret": process.env.ADMIN_SIGNUP_SECRET || "" }),
    },
    body: body ? JSON.stringify(body) : undefined,
    cache: "no-store",
    signal: AbortSignal.timeout(8000),
  })
  const data = await response.json()
  if (!response.ok)
    throw new TeamError(
      response.status === 400 ? data.error : "Policy service unavailable. Retry shortly.",
      response.status,
    )
  return data
}
