package com.metercedes.securenotes.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import jakarta.validation.groups.Default;

public record NoteDto(
        Long id,
        @NotBlank(groups = Complete.class, message = "Title is required")
        @Pattern(regexp = "(?sU)\\s*\\S.*", message = "Title cannot be blank")
        @Size(max = 200) String title,
        @Size(max = 10_000) String content) {
    public interface Complete extends Default {
    }
}
