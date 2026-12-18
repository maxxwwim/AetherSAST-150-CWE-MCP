vec3 aetherBackdrop(vec2 aspectUv, vec2 worldCam, float zoom, float timeSec) {
  // Atmospheric Frontend (Ice Cyan) -> Violet -> Blood DB (Deep Crimson) gradient
  float gradT = clamp(aspectUv.x * 0.72 + 0.5, 0.0, 1.0);
  vec3 leftToMid = mix(u_theme_colors[0], u_theme_colors[1], smoothstep(0.0, 0.52, gradT));
  vec3 baseGrad = mix(leftToMid, u_theme_colors[2], smoothstep(0.42, 1.0, gradT));

  // Orthogonal PCB telemetry bus grid
  vec2 camShift = worldCam * 0.0035;
  float scale = 9.5 * max(0.25, u_params.x);
  vec2 p = aspectUv * scale + camShift;

  vec2 majorG = abs(fract(p * 0.25 - 0.5) - 0.5) / max(fwidth(p * 0.25), vec2(0.002));
  float majorLine = 1.0 - min(min(majorG.x, majorG.y), 1.0);

  vec2 minorG = abs(fract(p - 0.5) - 0.5) / max(fwidth(p), vec2(0.003));
  float minorLine = 1.0 - min(min(minorG.x, minorG.y), 1.0);

  // Flowing directional telemetry pulse traveling Frontend -> Blood DB
  float flowPulse = pow(0.5 + 0.5 * sin(aspectUv.x * 8.0 - timeSec * 1.6 * u_params.w), 3.0);
  float n1 = aetherNoise2(aspectUv * 2.5 + vec2(timeSec * 0.05 * u_params.w, -timeSec * 0.03));

  vec3 gridTint = mix(vec3(0.22, 0.74, 0.97), u_theme_colors[3] * 2.2, smoothstep(0.15, 0.92, gradT));
  float dist = length(aspectUv);
  float vig = clamp(1.0 - dist * 0.48, 0.36, 1.0);

  vec3 col = baseGrad * vig;
  col += gridTint * (majorLine * 0.20 + minorLine * 0.06) * (0.65 + 0.45 * flowPulse);
  col += u_theme_colors[3] * smoothstep(0.55, 1.0, gradT) * (0.18 + 0.14 * n1) * vig;
  return col;
}
