package com.unacas.nact.agent;

public record AgentContext(
        long taskId,
        String taskKey,
        long userId,
        long certId,
        String certFingerprint,
        String bodyHash,
        int protocolVersion,
        String sourceIp) {}
