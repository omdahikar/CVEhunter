<?php
// In example.php

$conn = mysqli_connect("db", "user", "password", "database");
$id = $_GET['id'];

// This line has a clear SQL Injection vulnerability (CWE-89)
$query = "SELECT * FROM products WHERE id = " . $id;

$result = mysqli_query($conn, $query);
?>