package com.monokek.identity.domain;

import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.NoRepositoryBean;
import org.springframework.data.repository.Repository;
import org.springframework.data.repository.query.Param;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@NoRepositoryBean
public interface UserRepository extends Repository<User, Long> {

    User save(User user);

    Optional<User> findById(Long id);

    List<User> findAll();

    Optional<User> findByEmail(String email);

    Optional<User> findByUuid(UUID uuid);

    boolean existsByEmail(String email);

    List<User> findByIdIn(Collection<Long> ids);

    List<User> findByBranchIdAndActiveTrue(Long branchId);

    // Native queries on purpose: User's @SQLRestriction hides revoked (soft-deleted) rows from every other query.

    @Query(value = "SELECT * FROM users WHERE deleted_at IS NOT NULL ORDER BY deleted_at DESC", nativeQuery = true)
    List<User> findRevoked();

    @Query(value = "SELECT * FROM users WHERE uuid = :uuid AND deleted_at IS NOT NULL", nativeQuery = true)
    Optional<User> findRevokedByUuid(@Param("uuid") String uuid);

    @Query(value = "SELECT COUNT(*) FROM users WHERE email = :email AND deleted_at IS NOT NULL", nativeQuery = true)
    long countRevokedByEmail(@Param("email") String email);
}
