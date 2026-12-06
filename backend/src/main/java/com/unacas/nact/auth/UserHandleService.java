package com.unacas.nact.auth;

import java.security.SecureRandom;
import org.springframework.stereotype.Service;

@Service
public final class UserHandleService {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final int HANDLE_BYTES = 32;

    public byte[] newHandle() {
        byte[] handle = new byte[HANDLE_BYTES];
        RANDOM.nextBytes(handle);
        return handle;
    }

}
