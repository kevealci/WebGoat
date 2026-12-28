/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.users;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.anonymous;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.owasp.webgoat.container.plugins.LessonTest;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

/** Negative security tests for the endpoint that resets the password of a user. */
class ResetPasswordSecurityTest extends LessonTest {

  private static final String RESET_PASSWORD = "/service/admin/users/{username}/reset-password";
  private static final String VICTIM = "webgoat-user";

  @MockitoSpyBean private UserService userService;

  @BeforeEach
  void useSecurity() {
    mockMvc =
        MockMvcBuilders.webAppContextSetup(wac)
            .apply(SecurityMockMvcConfigurers.springSecurity())
            .build();
  }

  @Test
  @DisplayName("authorization: a regular user cannot reset the password of another user")
  void regularUserIsForbidden() throws Exception {
    mockMvc
        .perform(
            post(RESET_PASSWORD, VICTIM).with(userWithRole("regular-user", WebGoatUser.ROLE_USER)))
        .andExpect(status().isForbidden());

    verify(userService, never()).resetPassword(any(), any());
  }

  @Test
  @DisplayName("authentication: a request without a session is rejected")
  void anonymousIsUnauthorized() throws Exception {
    mockMvc
        .perform(
            post(RESET_PASSWORD, VICTIM)
                .with(anonymous())
                .header("X-Requested-With", "XMLHttpRequest"))
        .andExpect(status().isUnauthorized());

    verify(userService, never()).resetPassword(any(), any());
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "' OR '1'='1",
        "<script>alert(1)<script>",
        "user name",
        "a-username-that-is-longer-than-the-45-characters"
      })
  @DisplayName("input validation: an invalid username is rejected")
  void invalidUsernameIsBadRequest(String username) throws Exception {
    mockMvc
        .perform(post(RESET_PASSWORD, username).with(admin()))
        .andExpect(status().isBadRequest());

    verify(userService, never()).resetPassword(any(), any());
  }

  @Test
  @DisplayName("error handling: an internal error does not expose details")
  void internalErrorDoesNotExposeDetails() throws Exception {
    doThrow(new IllegalStateException("database failure"))
        .when(userService)
        .resetPassword(anyString(), anyString());

    mockMvc
        .perform(post(RESET_PASSWORD, VICTIM).with(admin()))
        .andExpect(status().isNotFound())
        .andExpect(content().string(not(containsString("IllegalStateException"))))
        .andExpect(content().string(not(containsString("database failure"))));
  }

  private static RequestPostProcessor admin() {
    return userWithRole("webgoat-admin", WebGoatUser.ROLE_ADMIN);
  }

  private static RequestPostProcessor userWithRole(String username, String role) {
    return user(username).authorities(new SimpleGrantedAuthority(role));
  }
}
