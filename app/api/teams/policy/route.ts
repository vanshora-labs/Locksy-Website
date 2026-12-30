import { db, digest, failure, Fleet, license, TeamError, worker } from "@/lib/teams"

type Install = { id: string; name: string; browser: string }

async function authorize(req: Request) {
  const token = req.headers.get("authorization")?.match(/^Bearer ([0-9a-f]{64})$/)?.[1]
  const activation = req.headers.get("x-locksy-activation")
  if (!token || !activation) throw new TeamError("Activate this browser with a team license.", 401)
  const redis = db()
  const key = "teams:install:" + digest(token)
  const install = await redis.get<Install>(key)
  if (!install) throw new TeamError("Unknown deployment.", 403)
  const plan = await license(install.id, true)
  if (!plan.activations.some((a) => a.id === activation))
    throw new TeamError("This seat is inactive.", 403)
  await redis.set(key + ":seat", activation, { nx: true })
  if ((await redis.get(key + ":seat")) !== activation)
    throw new TeamError("Download a fresh setup file.", 409)
  return { ...install, activation }
}

export async function GET(req: Request) {
  try {
    const { id } = await authorize(req)
    const fleet = await db().get<Fleet>("teams:fleet:" + id)
    if (!fleet) throw new TeamError("Missing organization.", 404)
    const state = await worker("/api/fleets/" + fleet.fleetId, fleet.adminToken)
    const latest = await db().get<number>("teams:fleet:" + id + ":version")
    if (latest && state.version < latest) throw new TeamError("Policy update in progress.", 503)
    const etag = '"v' + state.version + '"'
    const headers = { ETag: etag, "Cache-Control": "private, no-store" }
    if (req.headers.get("if-none-match") === etag) return new Response(null, { status: 304, headers })
    return Response.json(state.policy, { headers })
  } catch (error) {
    return failure(error)
  }
}

export async function POST(req: Request) {
  try {
    const { id, name, browser, activation } = await authorize(req)
    const { version, failed } = await req.json()
    if (!Number.isSafeInteger(version) || version < 0 || typeof failed !== "boolean")
      throw new TeamError("Invalid report.")
    await db().hset("teams:reports:" + id, {
      [activation]: { name, browser, version, failed, seen: Date.now() },
    })
    return Response.json({ ok: true })
  } catch (error) {
    return failure(error)
  }
}
