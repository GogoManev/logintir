package com.gm.logintir.repository;

import java.util.Optional;
import java.util.UUID;

import com.gm.logintir.model.AppUser;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.transaction.annotation.Transactional;

public interface AppUserRepository extends JpaRepository<AppUser, UUID> {
    Optional<AppUser> findByEmail(String email);

    @Modifying
    @Transactional
    @Query(value = """
            INSERT INTO app_users (id, email, password_hash)
            VALUES (:id, :email, :passwordHash)
            ON CONFLICT (email) DO NOTHING
            """, nativeQuery = true)
    int insertIfEmailAvailable(@Param("id") UUID id, @Param("email") String email,
                               @Param("passwordHash") String passwordHash);
}
