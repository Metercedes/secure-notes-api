package com.metercedes.securenotes.repository;

import com.metercedes.securenotes.model.User;
import jakarta.persistence.LockModeType;
import java.util.Optional;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.jpa.repository.JpaRepository;

public interface UserRepository extends JpaRepository<User, Long> {

    Optional<User> findByUsername(String username);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    Optional<User> findLockedByUsername(String username);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select u from User u where u.id = (select t.user.id from RefreshToken t where t.tokenHash = :hash)")
    Optional<User> lockTokenOwner(String hash);

    boolean existsByUsername(String username);

    boolean existsByEmail(String email);
}
