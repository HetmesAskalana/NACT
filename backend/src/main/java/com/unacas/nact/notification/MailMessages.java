package com.unacas.nact.notification;

import com.unacas.nact.auth.UserLocale;
import java.text.MessageFormat;
import java.util.Locale;
import java.util.Map;
import java.util.ResourceBundle;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.stereotype.Component;

@Component
public final class MailMessages {
    private static final String BASE_NAME = "i18n.mail";
    private static final ResourceBundle.Control CONTROL =
            ResourceBundle.Control.getNoFallbackControl(ResourceBundle.Control.FORMAT_PROPERTIES);
    private final Map<String, ResourceBundle> bundles = new ConcurrentHashMap<>();

    public String text(String locale, String key, Object... arguments) {
        String code = UserLocale.orDefault(locale);
        ResourceBundle bundle = bundles.computeIfAbsent(code, this::load);
        String pattern = bundle.containsKey(key) ? bundle.getString(key) : load("en").getString(key);
        return new MessageFormat(pattern, Locale.forLanguageTag(code)).format(arguments);
    }

    public boolean has(String locale, String key) {
        String code = UserLocale.orDefault(locale);
        return bundles.computeIfAbsent(code, this::load).containsKey(key)
                || load("en").containsKey(key);
    }

    private ResourceBundle load(String code) {
        return ResourceBundle.getBundle(
                BASE_NAME,
                Locale.forLanguageTag(code),
                MailMessages.class.getClassLoader(),
                CONTROL);
    }
}
