vec3 aetherBackdrop(vec2 aspectUv, vec2 worldCam, float zoom, float timeSec) {
  // Royal Cyber-Hotel architectural isometric grid + soft nebula aurora
  vec2 camShift = worldCam * 0.004;
  vec2 p = aspectUv * (9.5 * max(0.25, u_params.x)) + camShift;

  // Isometric diamond grid (Web3Hotel floor tiles)
  vec2 iso = vec2(p.x * 0.866025 + p.y * 0.5, -p.x * 0.866025 + p.y * 0.5);
  vec2 g = abs(fract(iso - 0.5) - 0.5) / max(fwidth(iso), vec2(0.0025));
  float gridLine = 1.0 - min(min(g.x, g.y), 1.0);

  // Subtle aurora wave
  float n1 = aetherNoise2(aspectUv * 2.4 + vec2(timeSec * 0.08 * u_params.w, -timeSec * 0.05));
  float n2 = aetherNoise2(aspectUv * 4.8 - vec2(timeSec * 0.06, timeSec * 0.09 * u_params.w));
  float aurora = smoothstep(0.32, 0.88, n1 * 0.65 + n2 * 0.45);

  // Vignette depth
  float dist = length(aspectUv);
  float vig = clamp(1.0 - dist * 0.62, 0.25, 1.0);

  vec3 col = mix(u_theme_colors[0], u_theme_colors[1], aurora * 0.55) * vig;
  col += u_theme_colors[2] * pow(aurora, 2.2) * 0.35;
  col += u_theme_colors[3] * gridLine * 0.14 * smoothstep(1.3, 0.2, dist);
  return col;
}
