// middleware.ts
import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";

/**
 * ==============================
 * ROUTE CONFIGURATION
 * ==============================
 * - public: routes anyone can access (even without being logged in)
 * - protected: routes that require authentication
 * - universal: API routes that have special handling (don’t require full auth flow)
 */
const ROUTES = {
  public: ["/login", "/register", "/forgot-password", "/"], 
  protected: ["/dashboard", "/profile", "/settings", "/admin"],
  universal: ["/api/auth", "/api/public"],
};

/**
 * ==============================
 * AUTH API ENDPOINTS
 * ==============================
 * These endpoints handle verifying and refreshing tokens.
 */
const AUTH_API = {
  verify: "/api/auth/verify",   // Used to check if accessToken is valid
  refresh: "/api/auth/refresh", // Used to get new accessToken (and refreshToken optionally)
};

/**
 * ==============================
 * MIDDLEWARE FUNCTION
 * ==============================
 * Runs on every request that matches the `config.matcher` below.
 */
export async function middleware(request: NextRequest) {
  const { pathname } = request.nextUrl;

  // Extract tokens from cookies
  const token = request.cookies.get("accessToken")?.value;
  const refreshToken = request.cookies.get("refreshToken")?.value;

  // Route checks
  const isPublic = matchRoute(pathname, ROUTES.public);
  const isProtected = matchRoute(pathname, ROUTES.protected);
  const isUniversal = matchRoute(pathname, ROUTES.universal);

  /**
   * ==============================
   * PUBLIC ROUTES
   * ==============================
   * - Always accessible
   * - BUT if user is already logged in, prevent them from seeing login/register
   */
  if (isPublic) {
    if (token && ["/login", "/register"].includes(pathname)) {
      return redirect("/dashboard", request);
    }
    return NextResponse.next();
  }

  /**
   * ==============================
   * UNIVERSAL ROUTES (e.g. auth APIs, public APIs)
   * ==============================
   * - Always allowed, no checks
   */
  if (isUniversal) return NextResponse.next();

  /**
   * ==============================
   * PROTECTED ROUTES
   * ==============================
   * - Require authentication
   * - If no tokens → redirect to login
   * - If access token exists → verify
   * - If invalid access token but refresh token exists → refresh it
   * - If refresh fails → redirect to login
   */
  if (isProtected) {
    // No tokens at all → must log in
    if (!token && !refreshToken) return redirectToLogin(request);

    // Access token exists → verify with API
    if (token && (await verifyAccessToken(token))) {
      return NextResponse.next(); // token valid → allow
    }

    // Access token invalid → try refreshing using refresh token
    if (refreshToken) {
      const newTokens = await refreshAccessToken(refreshToken);
      if (newTokens) {
        // Successfully refreshed → set new cookies and continue
        return setAuthCookies(NextResponse.next(), newTokens);
      }
    }

    // If both access + refresh failed → login required
    return redirectToLogin(request);
  }

  /**
   * ==============================
   * DEFAULT (fallback)
   * ==============================
   * If not public/protected/universal → allow by default
   */
  return NextResponse.next();
}

/* ======================================================
   HELPER FUNCTIONS
   ====================================================== */

/**
 * Match a route:
 * - Exact match (`pathname === route`)
 * - Or prefix match (`pathname.startsWith(route)`)
 */
function matchRoute(pathname: string, routes: string[]) {
  return routes.some((route) => pathname === route || pathname.startsWith(route));
}

/**
 * Verify the access token with the backend
 * - Sends POST to /api/auth/verify
 * - Returns true if valid, false if not
 */
async function verifyAccessToken(token: string) {
  try {
    const res = await fetch(getAbsoluteUrl(AUTH_API.verify), {
      method: "POST",
      headers: { 
        "Content-Type": "application/json", 
        Authorization: `Bearer ${token}` 
      },
    });
    return res.ok; // If status is 200, token is valid
  } catch {
    return false; // Any error → treat as invalid
  }
}

/**
 * Refresh the access token using refresh token
 * - Calls /api/auth/refresh with refreshToken
 * - Returns { accessToken, refreshToken? } if successful
 * - Returns null if refresh fails
 */
async function refreshAccessToken(refreshToken: string) {
  try {
    const res = await fetch(getAbsoluteUrl(AUTH_API.refresh), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refreshToken }),
    });

    if (!res.ok) return null; // Refresh failed
    return res.json();        // New tokens returned
  } catch {
    return null;
  }
}

/**
 * Set authentication cookies (after refresh or login)
 * - accessToken: expires in 15 minutes
 * - refreshToken: expires in 7 days (if returned)
 */
function setAuthCookies(response: NextResponse, tokens: { accessToken: string; refreshToken?: string }) {
  response.cookies.set("accessToken", tokens.accessToken, cookieOptions(15 * 60));

  if (tokens.refreshToken) {
    response.cookies.set("refreshToken", tokens.refreshToken, cookieOptions(7 * 24 * 60 * 60));
  }

  return response;
}

/**
 * Redirect user to login
 * - Attaches `from` query param → so we can send them back later
 * - Deletes both cookies (access + refresh)
 */
function redirectToLogin(request: NextRequest) {
  const url = new URL("/login", request.url);
  url.searchParams.set("from", request.nextUrl.pathname);

  const response = NextResponse.redirect(url);

  // ✅ Delete cookies cleanly
  response.cookies.delete("accessToken");
  response.cookies.delete("refreshToken");

  return response;
}

/**
 * Generic redirect helper (used for public route redirect)
 */
function redirect(path: string, request: NextRequest) {
  return NextResponse.redirect(new URL(path, request.url));
}

/**
 * Default cookie options for auth cookies
 * - httpOnly: prevents JS access
 * - secure: only HTTPS in production
 * - sameSite: strict → CSRF protection
 * - maxAge: configurable per cookie
 */
function cookieOptions(maxAge: number) {
  return {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict" as const,
    maxAge,
  };
}

/**
 * Convert relative API route to absolute URL
 * - Uses NEXTAUTH_URL if provided
 * - Falls back to localhost:3000 in dev
 */
function getAbsoluteUrl(relativeUrl: string) {
  return `${process.env.NEXTAUTH_URL || "http://localhost:3000"}${relativeUrl}`;
}

/**
 * ==============================
 * NEXT.JS CONFIG
 * ==============================
 * matcher: Defines which requests run through this middleware
 * - Excludes Next.js internals (_next/static, _next/image, favicon, image files)
 */
export const config = {
  matcher: [
    "/((?!_next/static|_next/image|favicon.ico|.*\\.(?:svg|png|jpg|jpeg|gif|webp)$).*)",
  ],
};
