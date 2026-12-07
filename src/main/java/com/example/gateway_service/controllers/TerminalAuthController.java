package com.example.gateway_service.controllers;

import java.io.IOException;
import java.net.URI;
import java.util.Set;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletResponse;

@Controller
public class TerminalAuthController {

  public static final String RETURN_COOKIE = "pm_terminal_return";
  public static final Set<String> ALLOWED_ORIGINS = Set.of(
      "http://localhost:4200",
      "http://127.0.0.1:4200",
      "https://terminal.mpdev.nl",
      "https://mpdev.nl",
      "https://www.mpdev.nl",
      "https://tunnel.mpdev.nl");

  @GetMapping("/auth/terminal/login")
  public void terminalLogin(@RequestParam(name = "returnTo", required = false) String returnTo,
      HttpServletResponse response) throws IOException {
    String origin = validateReturnTo(returnTo);
    Cookie cookie = new Cookie(RETURN_COOKIE, encode(origin));
    cookie.setHttpOnly(true);
    cookie.setSecure(origin.startsWith("https://"));
    cookie.setPath("/");
    cookie.setMaxAge(300);
    response.addCookie(cookie);
    response.sendRedirect("/oauth2/authorization/google");
  }

  public static String validateReturnTo(String returnTo) {
    if (returnTo == null || returnTo.isBlank()) {
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Missing returnTo");
    }
    URI uri;
    try {
      uri = URI.create(returnTo);
    } catch (Exception e) {
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid returnTo");
    }
    String origin = originOf(uri);
    if (origin == null || !ALLOWED_ORIGINS.contains(origin)) {
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "returnTo origin not allowed");
    }
    // only allow returning to root/app paths on known origins
    String path = uri.getPath();
    if (path == null || path.isBlank()) path = "/";
    if (!path.startsWith("/")) path = "/";
    String query = uri.getQuery() == null ? "" : "?" + uri.getQuery();
    return origin + path + query;
  }

  public static String originOf(URI uri) {
    String scheme = uri.getScheme();
    String host = uri.getHost();
    int port = uri.getPort();
    if (scheme == null || host == null) return null;
    boolean defaultPort = ("https".equals(scheme) && port == -1) || ("http".equals(scheme) && port == -1)
        || ("https".equals(scheme) && port == 443) || ("http".equals(scheme) && port == 80);
    return defaultPort ? scheme + "://" + host : scheme + "://" + host + ":" + port;
  }

  public static String encode(String value) {
    return java.util.Base64.getUrlEncoder().withoutPadding()
        .encodeToString(value.getBytes(java.nio.charset.StandardCharsets.UTF_8));
  }

  public static String decode(String value) {
    try {
      return new String(java.util.Base64.getUrlDecoder().decode(value), java.nio.charset.StandardCharsets.UTF_8);
    } catch (Exception e) {
      return null;
    }
  }
}
