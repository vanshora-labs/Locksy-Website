import { NextRequest, NextResponse } from "next/server"
import { randomBytes, randomInt } from "node:crypto"
import {
  db,
  digest,
  failure,
  Fleet,
  license,
  polar,
  Report,
  TeamError,
  validateKey,
  worker,
} from "@/lib/teams"

const cookie = "locksy_team_session"
const random = () => randomBytes(32).toString("hex")

async function login(key: string) {
  const redis = db()
  if (!key || key.length > 256) throw new TeamError("Check your license key.")
  const throttle = "teams:mail:" + digest(key)
  if (!(await redis.set(throttle, 1, { nx: true, ex: 60 })))
    throw new TeamError("Wait one minute before requesting another code.", 429)
  const plan = await validateKey(key)
  const customer = await polar("customers/" + encodeURIComponent(plan.customer_id))
  if (!customer.email || !process.env.EMAIL_FROM || !process.env.RESEND_API_KEY)
    throw new TeamError("Email delivery is unavailable.", 503)
  const code = String(randomInt(100000, 1000000))
  const challenge = random()
  const sent = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: {
      Authorization: "Bearer " + process.env.RESEND_API_KEY,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      from: process.env.EMAIL_FROM,
      to: [customer.email],
      subject: "Sign in to Locksy Teams",
      text: "Your Locksy Teams sign-in code is " + code + ". It expires in 10 minutes. Keep it private.",
    }),
  })
  if (!sent.ok) throw new TeamError("Could not deliver the sign-in email.", 503)
  await redis.set("teams:code:" + digest(challenge + code), plan.id, { ex: 600 })
  return Response.json({ challenge })
}

export async function POST(req: NextRequest) {
  try {
    if (
      req.headers.get("origin") !== req.nextUrl.origin ||
      !req.headers.get("content-type")?.startsWith("application/json")
    ) {
      throw new TeamError("Open Teams on the Locksy website.", 403)
    }
    const input = await req.json()
    if (!["login", "verify", "logout", "load", "create", "deploy", "publish"].includes(input.action))
      throw new TeamError("Invalid request.")
    const redis = db()
    if (input.action === "login") return await login(String(input.key).trim())
    if (input.action === "verify") {
      if (!/^[a-f0-9]{64}$/.test(input.challenge) || !/^[0-9]{6}$/.test(input.code))
        throw new TeamError("Enter the six-digit code.")
      const attempts = "teams:attempts:" + digest(String(input.challenge))
      const count = await redis.incr(attempts)
      if (count === 1) await redis.expire(attempts, 600)
      if (count > 5) throw new TeamError("Request a new sign-in code.")
      const id = await redis.getdel<string>("teams:code:" + digest(String(input.challenge) + input.code))
      if (!id) throw new TeamError("Check your code or request a new one.")
      const session = random()
      await redis.set("teams:session:" + digest(session), id, { ex: 28800 })
      const response = NextResponse.json({ signedIn: true })
      response.cookies.set(cookie, session, {
        httpOnly: true,
        secure: req.nextUrl.protocol === "https:",
        sameSite: "strict",
        path: "/api/teams",
        maxAge: 28800,
      })
      return response
    }
    const sessionKey = "teams:session:" + digest(req.cookies.get(cookie)?.value || "")
    if (input.action === "logout") {
      await redis.del(sessionKey)
      const response = NextResponse.json({ signedIn: false })
      response.cookies.set(cookie, "", { maxAge: 0, path: "/api/teams" })
      return response
    }
    const id = await redis.get<string>(sessionKey)
    if (!id) throw new TeamError("Sign in to continue.", 401)
    const plan = await license(id)
    const fleetKey = "teams:fleet:" + id
    // Serialize changes for a license across concurrent website requests.
    const mutating = input.action === "publish" || input.action === "create"
    const lock = fleetKey + ":write"
    const owner = random()
    if (mutating && !(await redis.set(lock, owner, { nx: true, ex: 45 }))) {
      throw new TeamError("Another change is in progress. Refresh in a moment.", 409)
    }
    try {
      let fleet = await redis.get<Fleet>(fleetKey)
      if (!fleet && input.action === "create") {
        const name = String(input.name || "").trim()
        if (!name || name.length > 80) throw new TeamError("Enter an organization name.")
        const created = await worker("/api/fleets", undefined, {
          organizationName: name,
          policy: { allowPasswordChange: true },
        })
        const { fleetId, adminToken, clientToken } = created
        await redis.set(fleetKey, { fleetId, adminToken, clientToken }, { nx: true })
        fleet = await redis.get<Fleet>(fleetKey)
      }
      const usage = { used: plan.activations.length, limit: plan.limit_activations }
      if (!fleet) return Response.json(usage)
      const path = "/api/fleets/" + fleet.fleetId
      if (input.action === "deploy") {
        const name = String(input.name || "").trim()
        if (!/^[a-zA-Z0-9 ._-]{1,50}$/.test(name) || !["Chrome", "Edge"].includes(input.browser)) {
          throw new TeamError("Use a short computer name with letters or numbers and choose a browser.")
        }
        const token = random()
        await redis.set("teams:install:" + digest(token), { id, name, browser: input.browser })
        return Response.json({ token })
      }
      let state = await worker(path, fleet.adminToken)
      const versionKey = fleetKey + ":version"
      const lastPublished = await redis.get<number>(versionKey)
      if (lastPublished && state.version < lastPublished) {
        throw new TeamError("Your latest policy is still syncing. Refresh in a moment.", 409)
      }
      if (input.action === "publish") {
        if (state.version !== input.version)
          throw new TeamError("The policy changed. Refresh before publishing.", 409)
        const { managedDomains, allowPauseExtension, allowLocalDomainLocks, masterPasswordHash } = input
        if (
          !Array.isArray(managedDomains) ||
          managedDomains.length > 500 ||
          managedDomains.some((d) => typeof d !== "string")
        ) {
          throw new TeamError("Enter up to 500 domains.")
        }
        if (!state.policy.masterPasswordHash && !masterPasswordHash && managedDomains?.length) {
          throw new TeamError("Set a managed password before locking sites.")
        }
        const policy = {
          managedDomains,
          allowPauseExtension,
          allowLocalDomainLocks,
          ...(masterPasswordHash ? { masterPasswordHash, allowPasswordChange: false } : {}),
        }
        state = await worker(path + "/policy", fleet.adminToken, { policy })
        await redis.set(versionKey, state.version)
      }
      const reports = await redis.hgetall<Record<string, Report>>("teams:reports:" + id)
      const computers = plan.activations.map((a) => {
        const report = reports?.[a.id]
        const status = !report
          ? "Pending"
          : Date.now() - report.seen > 180000
            ? "Offline"
            : report.failed
              ? "Failed"
              : report.version === state.version
                ? "Current"
                : "Pending"
        return {
          id: a.id,
          name: report?.name || a.label,
          browser: report?.browser,
          seen: report?.seen,
          status,
        }
      })
      const p = state.policy
      return Response.json({
        ...usage,
        computers,
        name: p.organizationName,
        version: state.version,
        domains: p.managedDomains,
        canPause: p.allowPauseExtension,
        localLocks: p.allowLocalDomainLocks,
        hasPassword: !!p.masterPasswordHash,
      })
    } finally {
      if (mutating) {
        await redis.eval(
          "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) end",
          [lock],
          [owner],
        )
      }
    }
  } catch (error) {
    return failure(error)
  }
}
