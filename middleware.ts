// middleware.ts
import { NextResponse } from 'next/server'
import type { NextRequest } from 'next/server'

// Route configurations
const publicRoutes = ['/login', '/register', '/forgot-password', '/']
const protectedRoutes = ['/dashboard', '/profile', '/settings', '/admin']
const universalRoutes = ['/api/auth', '/api/public'] // Accessible without full auth

// Auth API endpoints
const AUTH_API = {
  verify: '/api/auth/verify',
  refresh: '/api/auth/refresh',
  logout: '/api/auth/logout'
}

export async function middleware(request: NextRequest) {
  const { pathname } = request.nextUrl
  const token = request.cookies.get('accessToken')?.value
  const refreshToken = request.cookies.get('refreshToken')?.value

  // Check if current path is public
  const isPublicRoute = publicRoutes.some(route => 
    pathname.startsWith(route) || pathname === route
  )

  // Check if current path is protected
  const isProtectedRoute = protectedRoutes.some(route => 
    pathname.startsWith(route)
  )

  // Check if current path is universal (API routes that need special handling)
  const isUniversalRoute = universalRoutes.some(route => 
    pathname.startsWith(route)
  )

  // Handle public routes - allow access regardless of auth status
  if (isPublicRoute) {
    // If user is authenticated and tries to access login/register, redirect to dashboard
    if (token && (pathname === '/login' || pathname === '/register')) {
      return NextResponse.redirect(new URL('/dashboard', request.url))
    }
    return NextResponse.next()
  }

  // Handle universal API routes - allow access with special handling
  if (isUniversalRoute) {
    return NextResponse.next()
  }

  // Handle protected routes
  if (isProtectedRoute) {
    // If no token at all, redirect to login
    if (!token && !refreshToken) {
      return redirectToLogin(request)
    }

    // Verify the access token
    if (token) {
      const isValid = await verifyAccessToken(token)
      if (isValid) {
        return NextResponse.next()
      }
    }

    // Try to refresh the token if access token is invalid but refresh token exists
    if (refreshToken) {
      try {
        const newTokens = await refreshAccessToken(refreshToken)
        if (newTokens) {
          // Create response with new tokens
          const response = NextResponse.next()
          
          // Set new access token
          response.cookies.set('accessToken', newTokens.accessToken, {
            httpOnly: true,
            secure: process.env.NODE_ENV === 'production',
            sameSite: 'strict',
            maxAge: 15 * 60 // 15 minutes
          })

          // Set new refresh token if provided
          if (newTokens.refreshToken) {
            response.cookies.set('refreshToken', newTokens.refreshToken, {
              httpOnly: true,
              secure: process.env.NODE_ENV === 'production',
              sameSite: 'strict',
              maxAge: 7 * 24 * 60 * 60 // 7 days
            })
          }

          return response
        }
      } catch (error) {
        console.error('Token refresh failed:', error)
        return redirectToLogin(request)
      }
    }

    // If all auth attempts fail, redirect to login
    return redirectToLogin(request)
  }

  // For all other routes, allow access
  return NextResponse.next()
}

// Configure which routes the middleware runs on
export const config = {
  matcher: [
    /*
     * Match all request paths except for the ones starting with:
     * - _next/static (static files)
     * - _next/image (image optimization files)
     * - favicon.ico (favicon file)
     * - public folder
     */
    '/((?!_next/static|_next/image|favicon.ico|.*\\.(?:svg|png|jpg|jpeg|gif|webp)$).*)',
  ],
}

// Helper function to verify access token
async function verifyAccessToken(token: string): Promise<boolean> {
  try {
    const response = await fetch(getAbsoluteUrl(AUTH_API.verify), {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${token}`
      }
    })

    return response.ok
  } catch (error) {
    console.error('Token verification failed:', error)
    return false
  }
}

// Helper function to refresh access token
async function refreshAccessToken(refreshToken: string): Promise<{ accessToken: string; refreshToken?: string } | null> {
  try {
    const response = await fetch(getAbsoluteUrl(AUTH_API.refresh), {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ refreshToken })
    })

    if (response.ok) {
      const data = await response.json()
      return {
        accessToken: data.accessToken,
        refreshToken: data.refreshToken // Optional: new refresh token
      }
    }
    return null
  } catch (error) {
    console.error('Token refresh failed:', error)
    return null
  }
}

// Helper function to redirect to login
function redirectToLogin(request: NextRequest) {
  const loginUrl = new URL('/login', request.url)
  loginUrl.searchParams.set('from', request.nextUrl.pathname)
  return NextResponse.redirect(loginUrl)
}

// Helper function to get absolute URL
function getAbsoluteUrl(relativeUrl: string): string {
  return `${process.env.NEXTAUTH_URL || 'http://localhost:3000'}${relativeUrl}`  // this is actualy a base URL from .env file
}
