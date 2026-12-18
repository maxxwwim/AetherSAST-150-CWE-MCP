void aetherNodeSurface(in NodeCtx ctx, out vec3 rgb, out float alpha) {
  // 3D Gradient Orb: bright cool highlight -> saturated stage body -> deep pulsing blood/core ring
  float pulse = 0.88 + 0.12 * sin(ctx.time * 3.2 + ctx.phase);
  float rot = ctx.angle + ctx.time * 1.05 + ctx.phase;
  float arcMask = 0.58 + 0.42 * smoothstep(-0.25, 0.65, cos(rot * 3.0));

  // Detect blood-red / crimson DB nodes for extra heartbeat glow
  float bloodFactor = clamp(ctx.color.r - max(ctx.color.g, ctx.color.b), 0.0, 1.0);
  float heartBeat = 1.0 + bloodFactor * 0.18 * pow(0.5 + 0.5 * sin(ctx.time * 4.5 + ctx.phase), 3.0);

  float coreR = (0.38 + 0.08 * ctx.metric0) * heartBeat;
  float core = 1.0 - smoothstep(0.0, coreR, ctx.r);

  // Subtle 3D spherical specular offset (top-left light source)
  float specDot = 1.0 - smoothstep(0.0, 0.26, length(ctx.uv - vec2(-0.12, -0.14)));

  // Crisp inner ring + segmented outer telemetry ring
  float innerRing = (1.0 - smoothstep(0.0, 0.065, abs(ctx.r - 0.56))) * 0.95;
  float outerRing = (1.0 - smoothstep(0.0, 0.052, abs(ctx.r - 0.82))) * 0.72 * arcMask * pulse;
  float aura = (1.0 - smoothstep(0.20, 1.0, ctx.r)) * (0.45 + 0.30 * ctx.metric0) * pulse;

  // Deepen core shadow slightly for blood-red richness while keeping edges luminous
  vec3 deepShade = ctx.color.rgb * mix(0.85, 0.62, bloodFactor);
  vec3 brightEdge = mix(ctx.color.rgb, vec3(0.98, 0.96, 1.0), 0.76);

  rgb = deepShade * (core * 0.98) + ctx.color.rgb * (aura * 0.92) + brightEdge * (specDot * 0.42 + innerRing * 0.85 + outerRing * 0.68);
  alpha = clamp(core * 0.99 + innerRing * 0.94 + outerRing * 0.72 + aura * 0.52, 0.0, 1.0);
}
