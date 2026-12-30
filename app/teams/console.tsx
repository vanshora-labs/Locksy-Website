"use client"

import { useEffect, useState } from "react"
import {
  ArrowRight,
  Building2,
  Check,
  Download,
  LayoutDashboard,
  LogOut,
  Monitor,
  RefreshCw,
  ShieldCheck,
} from "lucide-react"
import styles from "./teams.module.css"

type Computer = { id: string; name: string; browser?: string; seen?: number; status: string }
type Team = {
  name?: string
  limit: number
  used: number
  domains: string[]
  computers: Computer[]
  version: number
  canPause: boolean
  localLocks: boolean
  hasPassword: boolean
}
const sections = ["Overview", "Computers", "Policy"]
const icons = [LayoutDashboard, Monitor, ShieldCheck]

async function passwordHash(password: string) {
  const salt = crypto.getRandomValues(new Uint8Array(16))
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, [
    "deriveBits",
  ])
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: 600000, hash: "SHA-256" },
    key,
    256,
  )
  const hex = (bytes: Uint8Array) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")
  return "600000:" + hex(salt) + ":" + hex(new Uint8Array(bits))
}

function download(browser: string, token: string) {
  const edge = browser === "Edge"
  const id = edge ? "igobelagfjckjogmmmgcngpdcccnohmn" : "kiediieibclgkcnkkmjlhmdainpoidim"
  const path = edge ? "Microsoft\\Edge" : "Google\\Chrome"
  const lines = [
    "Windows Registry Editor Version 5.00",
    "",
    "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\" + path + "\\3rdparty\\extensions\\" + id + "\\policy]",
    '"remotePolicyUrl"="' +
      (location.hostname === "www.locksy.dev" ? location.origin : "https://staging.locksy.dev") +
      '/api/teams/policy"',
    '"remotePolicyToken"="' + token + '"',
    '"remotePolicyPollIntervalMinutes"=dword:00000001',
    "",
  ]
  const file = new Blob([
    new Uint16Array(Array.from("\ufeff" + lines.join("\r\n"), (c) => c.charCodeAt(0))),
  ])
  const link = document.createElement("a")
  link.href = URL.createObjectURL(file)
  link.download = "Locksy-" + browser + ".reg"
  link.click()
  setTimeout(() => URL.revokeObjectURL(link.href), 1000)
}

export default function Console() {
  const [team, setTeam] = useState<Team>()
  const [challenge, setChallenge] = useState("")
  const [page, setPage] = useState("Overview")
  const [busy, setBusy] = useState(true)
  const [notice, setNotice] = useState("")
  const [error, setError] = useState("")
  const [browser, setBrowser] = useState("Chrome")
  const [downloaded, setDownloaded] = useState(false)
  const [review, setReview] = useState<Record<string, unknown>>()

  async function run(action: string, data: Record<string, unknown> = {}) {
    setBusy(true)
    setError("")
    setNotice("")
    try {
      const response = await fetch("/api/teams", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action, ...data }),
      })
      const result = await response.json().catch(() => ({ error: "Could not reach Teams. Try again." }))
      if (response.status === 401 || (action === "logout" && response.ok)) {
        setDownloaded(false)
        setTeam(undefined)
        setChallenge("")
        setReview(undefined)
        setPage("Overview")
        return
      }
      if (!response.ok) throw new Error(result.error)
      if (action === "login") setChallenge(result.challenge)
      else if (action === "verify") {
        setChallenge("")
        await run("load")
      } else if (action === "deploy") {
        download(String(data.browser), result.token)
        setDownloaded(true)
      } else {
        setTeam(result)
        if (action === "publish") {
          setReview(undefined)
          setPage("Computers")
          setNotice("Policy published. Refresh in a minute to check each browser.")
        }
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "Unable to connect. Try again.")
    } finally {
      setBusy(false)
    }
  }

  useEffect(() => {
    void run("load")
  }, [])
  const current = team?.computers?.filter((c) => c.status === "Current").length || 0
  const groups = new Map<string, Computer[]>()
  for (const computer of team?.computers || []) {
    const name = computer.name || "Unnamed installation"
    groups.set(name, [...(groups.get(name) || []), computer])
  }
  const message = (
    <div aria-live="polite">
      {error && <p role="alert">{error}</p>}
      {notice && <p>{notice}</p>}
    </div>
  )
  const brand = (
    <a className={styles.brand} href="/">
      <ShieldCheck size={24} />
      Locksy <span>Teams</span>
    </a>
  )
  const logout = (
    <button className={styles.quiet} disabled={busy} onClick={() => run("logout")}>
      <LogOut />
      Sign out
    </button>
  )
  if (!team?.name)
    return (
      <main className={styles.root}>
        <div className={styles.top}>
          {brand}
          {team && logout}
        </div>
        <form
          className={styles.login}
          key={team ? "name" : challenge || "login"}
          onSubmit={(e) => {
            e.preventDefault()
            const values = Object.fromEntries(new FormData(e.currentTarget))
            void run(team ? "create" : challenge ? "verify" : "login", { ...values, challenge })
          }}
        >
          <Building2 size={32} />
          <h1>
            {team ? "Name your organization" : challenge ? "Check your email" : "Sign in to Teams"}
          </h1>
          <p>
            {team
              ? "This name appears in managed browsers."
              : challenge
                ? "Enter the six-digit code sent to the purchaser’s email. It expires in 10 minutes."
                : "Use the Team or Business key from your purchase email. We’ll send the purchaser a sign-in code."}
          </p>
          {team ? (
            <label>
              Organization name
              <input name="name" required maxLength={80} />
            </label>
          ) : challenge ? (
            <label>
              Sign-in code
              <input
                name="code"
                inputMode="numeric"
                autoComplete="one-time-code"
                required
                pattern="[0-9]{6}"
              />
            </label>
          ) : (
            <label>
              License key
              <input name="key" type="password" required autoComplete="off" />
            </label>
          )}
          {message}
          <button disabled={busy}>
            {busy ? "Please wait…" : team ? "Create organization" : challenge ? "Sign in" : "Send code"}
            <ArrowRight />
          </button>
          {challenge && (
            <button type="button" className={styles.quiet} onClick={() => setChallenge("")}>
              Start again
            </button>
          )}
          {!team && !challenge && <a href="/enterprise">Compare plans</a>}
        </form>
      </main>
    )

  return (
    <main className={styles.root}>
      <div className={styles.top}>
        {brand}
        {logout}
      </div>
      <div className={styles.shell}>
        <aside>
          <strong>{team.name}</strong>
          <nav>
            {sections.map((section, i) => {
              const Icon = icons[i]
              return (
                <button
                  key={section}
                  disabled={busy}
                  aria-current={page === section ? "page" : undefined}
                  onClick={() => {
                    setPage(section)
                    setError("")
                    setNotice("")
                    setReview(undefined)
                  }}
                >
                  <Icon />
                  {section}
                </button>
              )
            })}
          </nav>
        </aside>
        <div className={styles.content}>
          <header>
            <h1>{page}</h1>
            {page !== "Policy" && (
              <button className={styles.quiet} disabled={busy} onClick={() => run("load")}>
                <RefreshCw />
                {busy ? "Checking…" : "Refresh"}
              </button>
            )}
          </header>
          {message}
          {page === "Overview" && (
            <>
              <div className={styles.summary}>
                <section>
                  <h2>{team.limit === 15 ? "Team" : "Business"} plan</h2>
                  <p>
                    <b>
                      {team.used} of {team.limit}
                    </b>{" "}
                    seats used. Chrome and Edge on one PC use two seats.
                  </p>
                  <progress aria-label="Seats used" value={team.used} max={team.limit} />
                  <a href={team.limit === 15 ? "/checkout?plan=business" : "/enterprise#inquiry"}>
                    {team.limit === 15 ? "Explore Business" : "Request more seats"}
                  </a>
                </section>
                <section>
                  <h2>Rollout</h2>
                  <p>
                    {current} of {team.used} activated browsers confirmed policy version {team.version}.
                  </p>
                  <button onClick={() => setPage("Computers")}>
                    View computers
                    <ArrowRight />
                  </button>
                </section>
              </div>
              <section>
                <h2>Set up a Windows computer</h2>
                <p>
                  Start with one PC. Install Locksy and activate your license in the Pro tab. Skip
                  activation if this browser already has a seat.
                </p>
                {team.used === team.limit && (
                  <p>All seats are in use. Release an unused seat before activating another browser.</p>
                )}
                <form
                  onSubmit={(e) => {
                    e.preventDefault()
                    void run("deploy", { browser, name: new FormData(e.currentTarget).get("name") })
                  }}
                >
                  <div className={styles.fields}>
                    <label>
                      Computer name
                      <input
                        name="name"
                        placeholder="Lab PC 01"
                        required
                        maxLength={50}
                        onChange={() => setDownloaded(false)}
                      />
                    </label>
                    <label>
                      Browser
                      <select
                        value={browser}
                        onChange={(e) => {
                          setBrowser(e.target.value)
                          setDownloaded(false)
                        }}
                      >
                        <option>Chrome</option>
                        <option>Edge</option>
                      </select>
                    </label>
                  </div>
                  <p>Give each PC a unique name. Use the same name for its second browser.</p>
                  <button disabled={busy}>
                    <Download />
                    Download {browser} setup
                  </button>
                </form>
                {downloaded && (
                  <div className={styles.steps}>
                    <h3>Apply the setup file</h3>
                    <ol>
                      <li>
                        On the named PC, open the downloaded .reg file. Approve the Windows administrator
                        prompt and confirm the import.
                      </li>
                      <li>
                        Restart {browser}. After one minute, open Computers and refresh. Each file is for
                        one browser installation.
                      </li>
                      <li>
                        Open Policy to set protection for everyone. Check the test PC before adding the
                        rest.
                      </li>
                    </ol>
                    <button
                      className={styles.quiet}
                      onClick={async () => {
                        try {
                          await navigator.clipboard.writeText(
                            "On the designated Windows PC with Locksy activated in " +
                              browser +
                              ", import the attached Locksy registry file as administrator, confirm the import and restart " +
                              browser +
                              ". Keep the file private.",
                          )
                          setNotice("Instructions copied.")
                        } catch {
                          setError("Copy the instructions above manually.")
                        }
                      }}
                    >
                      Copy instructions for IT
                    </button>
                  </div>
                )}
              </section>
            </>
          )}
          {page === "Computers" && (
            <section>
              <h2>
                {current} of {team.used} browsers current
              </h2>
              <p>
                Pending browsers need setup or a newer policy. Offline means no report for three minutes.
                For failures, check the license and use Sync in Locksy.
              </p>
              {!team.used && (
                <button onClick={() => setPage("Overview")}>
                  Set up your first computer
                  <ArrowRight />
                </button>
              )}
              {Array.from(groups, ([name, rows]) => (
                <div key={name} className={styles.group}>
                  <h3>{name}</h3>
                  {rows.map((c) => (
                    <div className={styles.row} key={c.id}>
                      <span>{c.browser || "Waiting for setup"}</span>
                      <span>{c.seen ? new Date(c.seen).toLocaleString() : "No check-in"}</span>
                      <strong data-status={c.status}>
                        {c.status === "Current" && <Check />}
                        {c.status}
                      </strong>
                    </div>
                  ))}
                </div>
              ))}
            </section>
          )}
          {page === "Policy" && (
            <section>
              <h2>Organization policy</h2>
              <p>Version {team.version} applies to every enrolled browser.</p>
              <form
                onSubmit={async (e) => {
                  e.preventDefault()
                  const data = new FormData(e.currentTarget)
                  const password = String(data.get("password") || "")
                  const managedDomains = [
                    ...new Set(String(data.get("domains")).split(/\s+/).filter(Boolean)),
                  ]
                  const patch = {
                    version: team.version,
                    managedDomains,
                    allowPauseExtension: data.has("pause"),
                    allowLocalDomainLocks: data.has("local"),
                    ...(password ? { masterPasswordHash: await passwordHash(password) } : {}),
                  }
                  setReview(patch)
                }}
                onChange={() => setReview(undefined)}
              >
                <label>
                  Sites to lock
                  <textarea
                    rows={5}
                    name="domains"
                    placeholder="example.com"
                    defaultValue={team.domains.join("\n")}
                  />
                </label>
                <p>Enter one domain per line. Remove a domain to stop enforcing its lock.</p>
                <label>
                  {team.hasPassword ? "Replace managed password" : "Managed password"}
                  <input
                    name="password"
                    type="password"
                    autoComplete="new-password"
                    minLength={12}
                    maxLength={128}
                  />
                </label>
                <p>
                  {team.hasPassword
                    ? "Leave empty to keep the current password."
                    : "Set a password before locking sites. It will control access across your organization."}
                </p>
                <label>
                  <input type="checkbox" name="pause" defaultChecked={team.canPause} />
                  Allow users to pause protection
                </label>
                <label>
                  <input type="checkbox" name="local" defaultChecked={team.localLocks} />
                  Allow users to add their own site locks
                </label>
                {!review && (
                  <button disabled={busy}>
                    Review changes
                    <ArrowRight />
                  </button>
                )}
              </form>
              {review && (
                <div className={styles.steps}>
                  <h3>Publish to all enrolled browsers?</h3>
                  <p>
                    {(review.managedDomains as string[]).length} managed sites.{" "}
                    {review.masterPasswordHash
                      ? "The shared password will change."
                      : "The password stays the same."}
                  </p>
                  <button disabled={busy} onClick={() => run("publish", review)}>
                    Publish policy
                  </button>
                </div>
              )}
            </section>
          )}
        </div>
      </div>
    </main>
  )
}
