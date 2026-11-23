<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Tests;

use Composer\Autoload\ClassLoader;
use Composer\InstalledVersions;
use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Core\Contract\OperationInterface;
use PhrameCms\Core\Contract\PolicyEnforcerInterface;
use PhrameCms\Core\Kernel;
use PhrameCms\Core\Operation\OperationBus;
use PHPUnit\Framework\TestCase;
use Psr\Http\Server\MiddlewareInterface;

final class BootstrapSmokeTest extends TestCase
{
    public function testPsr4AutoloadingIsConfigured(): void
    {
        self::assertTrue(class_exists(self::class));

        $vendorDir = realpath(dirname(__DIR__) . '/vendor');
        self::assertNotFalse($vendorDir);

        $loaders = ClassLoader::getRegisteredLoaders();
        self::assertArrayHasKey($vendorDir, $loaders);

        $prefixes = $loaders[$vendorDir]->getPrefixesPsr4();
        self::assertArrayHasKey('PhrameCms\\Mcp\\', $prefixes);
        self::assertArrayHasKey('PhrameCms\\Mcp\\Tests\\', $prefixes);

        $expectedSrc = realpath(dirname(__DIR__) . '/src');
        $expectedTests = realpath(dirname(__DIR__) . '/tests');
        self::assertNotFalse($expectedSrc);
        self::assertNotFalse($expectedTests);

        $srcPaths = array_map(
            static fn(string $path): string|false => realpath($path),
            $prefixes['PhrameCms\\Mcp\\'],
        );
        $testsPaths = array_map(
            static fn(string $path): string|false => realpath($path),
            $prefixes['PhrameCms\\Mcp\\Tests\\'],
        );

        self::assertContains($expectedSrc, $srcPaths);
        self::assertContains($expectedTests, $testsPaths);
    }

    public function testCoreAndEcosystemDependenciesAreInstalledAndAutoloadable(): void
    {
        self::assertTrue(class_exists(Kernel::class));
        self::assertTrue(class_exists(OperationBus::class));
        self::assertTrue(interface_exists(OperationInterface::class));
        self::assertTrue(interface_exists(PolicyEnforcerInterface::class));
        self::assertTrue(interface_exists(ActorInterface::class));
        self::assertTrue(interface_exists(MiddlewareInterface::class));

        self::assertTrue(InstalledVersions::isInstalled('phramecms/core'));
        self::assertTrue(InstalledVersions::isInstalled('phramecms/user'));
        self::assertTrue(InstalledVersions::isInstalled('phramecms/routing'));
        self::assertTrue(InstalledVersions::isInstalled('phramecms/entity'));
        self::assertTrue(InstalledVersions::isInstalled('phramecms/config'));
    }
}
